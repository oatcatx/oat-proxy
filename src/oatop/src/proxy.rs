//! Multi-kernel proxy stats collector on loopback:
//! - concord & mihomo: Clash REST API (/connections)
//! - sing-box 1.14: gRPC-Web API (/daemon.StartedService/SubscribeStatus & SubscribeConnections)
//!
//! Tracks traffic split by inbound (hy2 / trojan) without ever persisting peer IP metadata
use prost::Message;
use serde::{Deserialize, Serialize};
use std::{
	collections::{HashMap, HashSet},
	io::Read,
	net::{IpAddr, SocketAddr},
	sync::{
		Arc, Mutex,
		atomic::{AtomicU8, Ordering},
	},
	thread,
	time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub const KERNELS: [&str; 3] = ["concord", "mihomo", "sing-box"];
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_PEERS_TRACKED: usize = 64;
const MAX_PEERS_VIEW: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Engine {
	None = 0,
	Concord = 1,
	Mihomo = 2,
	SingBox = 3,
}

impl Engine {
	pub fn from_name(name: Option<&str>) -> Self {
		match name {
			Some("concord") => Self::Concord,
			Some("mihomo") => Self::Mihomo,
			Some("sing-box") => Self::SingBox,
			_ => Self::None,
		}
	}

	pub fn from_u8(v: u8) -> Self {
		match v {
			1 => Self::Concord,
			2 => Self::Mihomo,
			3 => Self::SingBox,
			_ => Self::None,
		}
	}

	pub fn as_str(self) -> Option<&'static str> {
		match self {
			Self::None => None,
			Self::Concord => Some("concord"),
			Self::Mihomo => Some("mihomo"),
			Self::SingBox => Some("sing-box"),
		}
	}

	pub fn is_clash(self) -> bool {
		matches!(self, Self::Concord | Self::Mihomo)
	}
}

// ============================================================================
// Clash REST API backend (concord / mihomo)
// ============================================================================

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ConnectionsResp {
	#[serde(default)]
	upload_total: u64,
	#[serde(default)]
	download_total: u64,
	#[serde(default)]
	connections: Option<Vec<ClashConn>>,
}

#[derive(Deserialize)]
struct ClashConn {
	id: String,
	#[serde(default)]
	metadata: ClashMeta,
	#[serde(default)]
	upload: u64,
	#[serde(default)]
	download: u64,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ClashMeta {
	#[serde(default)]
	network: String,
	#[serde(rename = "type", default)]
	kind: String,
	#[serde(default, rename = "sourceIP")]
	source_ip: String,
	#[serde(default)]
	inbound_name: String,
}

fn classify_clash(meta: &ClashMeta) -> Option<usize> {
	match meta.inbound_name.as_str() {
		"hy2" => return Some(0),
		"trojan" => return Some(1),
		_ => {}
	}
	let k = meta.kind.to_ascii_lowercase();
	if k.contains("hysteria") || k == "hy2" {
		Some(0)
	} else if k.contains("trojan") {
		Some(1)
	} else {
		None
	}
}

#[derive(Default)]
struct ClashTracker {
	ready: bool,
	last_global: [u64; 2],
	proto_cum: [[u64; 2]; 2],
	ip_cum: [HashMap<IpAddr, [u64; 2]>; 2],
	proto_ip_live: [HashMap<IpAddr, (usize, usize, usize)>; 2],
	last_active_ip: [Option<IpAddr>; 2],
	active: HashMap<String, (usize, u64, u64)>,
	last_active_proto: Option<usize>,
	clients: u64,
	tcp: usize,
	flows: [usize; 2],
	proto_clients: [usize; 2],
	proto_tcp: [usize; 2],
	proto_udp: [usize; 2],
}

impl ClashTracker {
	fn reset_session(&mut self) {
		self.ready = false;
		self.last_global = [0, 0];
		self.proto_cum = [[0, 0], [0, 0]];
		self.ip_cum[0].clear();
		self.ip_cum[1].clear();
		self.proto_ip_live[0].clear();
		self.proto_ip_live[1].clear();
		self.last_active_ip = [None, None];
		self.active.clear();
		self.last_active_proto = None;
		self.clients = 0;
		self.tcp = 0;
		self.flows = [0, 0];
		self.proto_clients = [0, 0];
		self.proto_tcp = [0, 0];
		self.proto_udp = [0, 0];
	}

	fn seed_session(&mut self, global: [u64; 2], proto_active: [[u64; 2]; 2]) {
		self.reset_session();
		let mut seeded = proto_active;
		for dir in 0..2 {
			let sum = seeded[0][dir].saturating_add(seeded[1][dir]);
			if sum > global[dir] {
				if global[dir] == 0 {
					seeded[0][dir] = 0;
					seeded[1][dir] = 0;
				} else {
					let h0 = ((seeded[0][dir] as u128 * global[dir] as u128) / sum as u128) as u64;
					seeded[0][dir] = h0;
					seeded[1][dir] = global[dir] - h0;
				}
			} else if global[dir] > sum {
				seeded[0][dir] = seeded[0][dir].saturating_add(global[dir] - sum);
			}
		}
		self.ready = true;
		self.last_global = global;
		self.proto_cum = seeded;
	}

	fn apply(&mut self, resp: ConnectionsResp) {
		let g = [resp.upload_total, resp.download_total];
		let restarted = self.ready && (g[0] < self.last_global[0] || g[1] < self.last_global[1]);
		if restarted {
			self.reset_session();
		}
		let g_delta = if self.ready && !restarted {
			[
				g[0].saturating_sub(self.last_global[0]),
				g[1].saturating_sub(self.last_global[1]),
			]
		} else {
			g
		};
		self.last_global = g;

		let conns = resp.connections.unwrap_or_default();
		let mut next_active = HashMap::with_capacity(conns.len().min(8192));
		let mut proto_ips: [HashSet<IpAddr>; 2] = [HashSet::new(), HashSet::new()];
		let mut ip_live: [HashMap<IpAddr, (usize, usize, usize)>; 2] = [HashMap::new(), HashMap::new()];
		let mut ip_delta: [HashMap<IpAddr, [u64; 2]>; 2] = [HashMap::new(), HashMap::new()];
		let mut flows = [0usize; 2];
		let mut proto_tcp = [0usize; 2];
		let mut proto_udp = [0usize; 2];
		let mut p_delta = [[0u64; 2]; 2];

		for c in conns {
			let Some(i) = classify_clash(&c.metadata) else {
				continue;
			};
			flows[i] += 1;
			let is_tcp = c.metadata.network.eq_ignore_ascii_case("tcp");
			let is_udp = c.metadata.network.eq_ignore_ascii_case("udp");
			if is_tcp {
				proto_tcp[i] += 1;
			} else if is_udp {
				proto_udp[i] += 1;
			}
			let (du, dd) = match self.active.get(&c.id) {
				Some(&(_, pu, pd)) => (c.upload.saturating_sub(pu), c.download.saturating_sub(pd)),
				None => (c.upload, c.download),
			};
			p_delta[i][0] = p_delta[i][0].saturating_add(du);
			p_delta[i][1] = p_delta[i][1].saturating_add(dd);
			if let Ok(ip) = c.metadata.source_ip.parse::<IpAddr>() {
				proto_ips[i].insert(ip);
				let cnt = ip_live[i].entry(ip).or_default();
				cnt.0 += 1;
				if is_tcp {
					cnt.1 += 1;
				} else if is_udp {
					cnt.2 += 1;
				}
				if ip_delta[i].contains_key(&ip) || ip_delta[i].len() < MAX_PEERS_TRACKED {
					let d = ip_delta[i].entry(ip).or_default();
					d[0] = d[0].saturating_add(du);
					d[1] = d[1].saturating_add(dd);
				}
			}
			if next_active.len() < 8192 {
				next_active.insert(c.id, (i, c.upload, c.download));
			}
		}

		for i in 0..2 {
			if ip_live[i].len() == 1 {
				self.last_active_ip[i] = ip_live[i].keys().next().copied();
			} else if let Some((&top_ip, _)) = ip_delta[i]
				.iter()
				.filter(|(_, d)| d[0] + d[1] > 0)
				.max_by_key(|(_, d)| d[0].saturating_add(d[1]))
			{
				self.last_active_ip[i] = Some(top_ip);
			}
		}

		if flows[0] > 0 && flows[1] == 0 {
			self.last_active_proto = Some(0);
		} else if flows[1] > 0 && flows[0] == 0 {
			self.last_active_proto = Some(1);
		} else if p_delta[0][0] + p_delta[0][1] > p_delta[1][0] + p_delta[1][1] {
			self.last_active_proto = Some(0);
		} else if p_delta[1][0] + p_delta[1][1] > 0 {
			self.last_active_proto = Some(1);
		}

		for dir in 0..2 {
			let observed = p_delta[0][dir].saturating_add(p_delta[1][dir]);
			if observed > g_delta[dir] {
				// Per-connection byte counters can race slightly ahead of uploadTotal/downloadTotal
				// in a single /connections snapshot (or on the first poll after seeding mid-session).
				// Clamp proportionally so proto_cum[0] + proto_cum[1] == last_global always holds.
				let cap = g_delta[dir];
				if cap == 0 {
					p_delta[0][dir] = 0;
					p_delta[1][dir] = 0;
				} else {
					let h0 = ((p_delta[0][dir] as u128 * cap as u128) / observed as u128) as u64;
					p_delta[0][dir] = h0;
					p_delta[1][dir] = cap - h0;
				}
				for i in 0..2 {
					let ip_obs: u64 = ip_delta[i]
						.values()
						.map(|d| d[dir])
						.fold(0u64, u64::saturating_add);
					if ip_obs > p_delta[i][dir] {
						let target_cap = p_delta[i][dir];
						if target_cap == 0 {
							for d in ip_delta[i].values_mut() {
								d[dir] = 0;
							}
						} else {
							let mut rem_cap = target_cap;
							let mut keys: Vec<IpAddr> = ip_delta[i].keys().copied().collect();
							keys.sort();
							let last_idx = keys.len().saturating_sub(1);
							for (idx, ip) in keys.into_iter().enumerate() {
								let d = ip_delta[i].get_mut(&ip).unwrap();
								if idx == last_idx {
									d[dir] = rem_cap.min(d[dir]);
								} else {
									let scaled = ((d[dir] as u128 * target_cap as u128) / ip_obs as u128) as u64;
									d[dir] = scaled.min(rem_cap);
									rem_cap = rem_cap.saturating_sub(d[dir]);
								}
							}
						}
					}
				}
			} else if g_delta[dir] > observed {
				let rem = g_delta[dir] - observed;
				let target = if flows[0] > 0 && flows[1] == 0 {
					0
				} else if flows[1] > 0 && flows[0] == 0 {
					1
				} else {
					self.last_active_proto.unwrap_or(0)
				};
				p_delta[target][dir] = p_delta[target][dir].saturating_add(rem);
				let ip_target = if ip_live[target].len() == 1 {
					ip_live[target].keys().next().copied()
				} else {
					self.last_active_ip[target]
				};
				if let Some(ip) = ip_target
					&& (ip_delta[target].contains_key(&ip) || ip_delta[target].len() < MAX_PEERS_TRACKED)
				{
					let d = ip_delta[target].entry(ip).or_default();
					d[dir] = d[dir].saturating_add(rem);
				}
			}
		}

		for i in 0..2 {
			self.proto_cum[i][0] = self.proto_cum[i][0].saturating_add(p_delta[i][0]);
			self.proto_cum[i][1] = self.proto_cum[i][1].saturating_add(p_delta[i][1]);
			for (ip, d) in &ip_delta[i] {
				if self.ip_cum[i].contains_key(ip) || self.ip_cum[i].len() < MAX_PEERS_TRACKED {
					let entry = self.ip_cum[i].entry(*ip).or_default();
					entry[0] = entry[0].saturating_add(d[0]);
					entry[1] = entry[1].saturating_add(d[1]);
				}
			}
		}

		self.active = next_active;
		self.clients = proto_ips[0].union(&proto_ips[1]).count() as u64;
		self.tcp = proto_tcp[0] + proto_tcp[1];
		self.flows = flows;
		self.proto_clients = [proto_ips[0].len(), proto_ips[1].len()];
		self.proto_tcp = proto_tcp;
		self.proto_udp = proto_udp;
		self.proto_ip_live = ip_live;
		self.ready = true;
	}

	fn snapshot(&self) -> Option<Sample> {
		let mut peers: [HashMap<IpAddr, PeerLive>; 2] = [HashMap::new(), HashMap::new()];
		for i in 0..2 {
			for (&ip, &cum) in &self.ip_cum[i] {
				peers[i].insert(
					ip,
					PeerLive {
						cum,
						..Default::default()
					},
				);
			}
			for (&ip, &(flows, tcp, udp)) in &self.proto_ip_live[i] {
				let entry = peers[i].entry(ip).or_default();
				entry.flows = flows;
				entry.tcp = tcp;
				entry.udp = udp;
			}
		}
		self.ready.then_some(Sample {
			up: self.last_global[0],
			down: self.last_global[1],
			clients: self.clients,
			tcp: self.tcp,
			detail: SampleDetail::Clash {
				flows: self.flows,
				clients: self.proto_clients,
				tcp: self.proto_tcp,
				udp: self.proto_udp,
				proto_cum: self.proto_cum,
				peers,
			},
		})
	}
}

#[derive(Clone)]
struct ClashApi {
	agent: ureq::Agent,
	auth: String,
	port: u16,
}

impl ClashApi {
	fn fetch_connections(&self) -> Result<ConnectionsResp> {
		let mut r = self
			.agent
			.get(format!("http://127.0.0.1:{}/connections", self.port))
			.header("Authorization", &self.auth)
			.header("Connection", "close")
			.call()?;
		if r.status() != 200 {
			return Err("proxy API error".into());
		}
		let body = r.body_mut().read_to_string()?;
		Ok(serde_json::from_str(&body)?)
	}
}

// ============================================================================
// sing-box 1.14 gRPC-Web API backend
// ============================================================================

#[derive(Message)]
struct Status {
	#[prost(bool, tag = "5")]
	available: bool,
	#[prost(uint64, tag = "8")]
	up: u64,
	#[prost(uint64, tag = "9")]
	down: u64,
}
#[derive(Message)]
struct Events {
	#[prost(message, repeated, tag = "1")]
	events: Vec<Event>,
	#[prost(bool, tag = "2")]
	reset: bool,
}
#[derive(Message)]
struct Event {
	#[prost(int32, tag = "1")]
	kind: i32,
	#[prost(string, tag = "2")]
	id: String,
	#[prost(uint64, tag = "4")]
	up: u64,
	#[prost(uint64, tag = "5")]
	down: u64,
	#[prost(uint64, tag = "6")]
	closed_at: u64,
	#[prost(message, optional, tag = "3")]
	connection: Option<Connection>,
}
#[derive(Clone, Message)]
struct Connection {
	#[prost(string, tag = "2")]
	inbound: String,
	#[prost(string, tag = "5")]
	network: String,
	#[prost(string, tag = "6")]
	source: String,
	#[prost(uint64, tag = "13")]
	closed_at: u64,
	#[prost(uint64, tag = "16")]
	up: u64,
	#[prost(uint64, tag = "17")]
	down: u64,
}

fn frame<M: Message + Default>(mut reader: impl Read) -> Result<M> {
	let mut header = [0; 5];
	reader.read_exact(&mut header)?;
	let len = u32::from_be_bytes(header[1..].try_into()?) as usize;
	if header[0] != 0 || len == 0 || len > MAX_FRAME {
		return Err("invalid gRPC-Web frame".into());
	}
	let mut buf = vec![0; len];
	reader.read_exact(&mut buf)?;
	Ok(M::decode(buf.as_slice())?)
}

#[derive(Default)]
struct SingBoxLive {
	ready: bool,
	active: HashMap<String, Connection>,
	closed: HashMap<String, Connection>,
}

impl SingBoxLive {
	fn reset(&mut self) {
		self.ready = false;
		self.active.clear();
		self.closed.clear();
	}

	fn apply(&mut self, events: Events) {
		if events.reset {
			self.active.clear();
			self.closed.clear();
			self.ready = true;
		}
		for e in events.events {
			match e.kind {
				0 | 2 => {
					let previous = self.active.remove(&e.id);
					let Some(mut c) = e.connection.or(previous) else {
						continue;
					};
					c.closed_at = c.closed_at.max(e.closed_at);
					if e.kind == 2 || c.closed_at != 0 {
						if self.closed.len() < 8192 && c.closed_at != 0 {
							self.closed.insert(e.id, c);
						}
					} else if self.active.len() < 8192 {
						self.active.insert(e.id, c);
					}
				}
				1 => {
					if let Some(c) = self.active.get_mut(&e.id) {
						c.up = c.up.saturating_add(e.up);
						c.down = c.down.saturating_add(e.down);
					}
				}
				_ => {}
			}
		}
	}

	fn take(&mut self) -> Vec<Connection> {
		self
			.active
			.values()
			.cloned()
			.chain(self.closed.drain().map(|(_, c)| c))
			.collect()
	}
}

#[derive(Clone)]
struct SingBoxRpc {
	agent: ureq::Agent,
	auth: String,
	port: u16,
}

impl SingBoxRpc {
	fn request(&self, method: &str) -> Result<ureq::Body> {
		let r = self
			.agent
			.post(format!(
				"http://127.0.0.1:{}/daemon.StartedService/{method}",
				self.port
			))
			.header("Content-Type", "application/grpc-web+proto")
			.header("X-Grpc-Web", "1")
			.header("Authorization", &self.auth)
			.header("Connection", "close")
			.send(&[0u8; 5][..])?;
		if r.status() != 200 {
			return Err("sing-box API error".into());
		}
		Ok(r.into_body())
	}

	fn stream(&self, live: &Mutex<SingBoxLive>, engine: &AtomicU8) -> Result<()> {
		let mut body = self.request("SubscribeConnections")?;
		let mut reader = body.as_reader();
		loop {
			if Engine::from_u8(engine.load(Ordering::Relaxed)) != Engine::SingBox {
				return Ok(());
			}
			let msg: Events = frame(&mut reader)?;
			live.lock().unwrap().apply(msg);
		}
	}
}

#[derive(Default)]
pub struct SingBoxInbound {
	connections: Vec<Connection>,
	ips: HashSet<IpAddr>,
	flows: usize,
	tcp: usize,
	udp: usize,
}

impl SingBoxInbound {
	fn push(&mut self, c: Connection) {
		if c.closed_at == 0 {
			self.flows += 1;
			if let Ok(addr) = c.source.parse::<SocketAddr>() {
				self.ips.insert(addr.ip());
			}
			match c.network.as_str() {
				"tcp" => self.tcp += 1,
				"udp" => self.udp += 1,
				_ => {}
			}
		}
		self.connections.push(c);
	}
}

fn parse_singbox(connections: Vec<Connection>, status: Status) -> Result<Sample> {
	if !status.available {
		return Err("incomplete sing-box snapshot".into());
	}
	let mut inbounds = [SingBoxInbound::default(), SingBoxInbound::default()];
	for c in connections {
		let i = match c.inbound.as_str() {
			"hy2" => 0,
			"trojan" => 1,
			_ => continue,
		};
		inbounds[i].push(c);
	}
	let clients = inbounds[0].ips.union(&inbounds[1].ips).count() as u64;
	let tcp = inbounds[0].tcp + inbounds[1].tcp;
	Ok(Sample {
		up: status.up,
		down: status.down,
		clients,
		tcp,
		detail: SampleDetail::SingBox { inbounds },
	})
}

// ============================================================================
// Unified Multi-Kernel Client
// ============================================================================

pub struct Client {
	engine: Arc<AtomicU8>,
	clash_api: ClashApi,
	clash_tracker: Arc<Mutex<ClashTracker>>,
	sb_rpc: SingBoxRpc,
	sb_live: Arc<Mutex<SingBoxLive>>,
}

impl Client {
	pub fn new(key: &str) -> Result<Self> {
		if key.len() != 64 || !key.bytes().all(|x| x.is_ascii_hexdigit()) {
			return Err("invalid collector credential".into());
		}
		let port = std::env::var("PROXY_STATS_PORT")
			.ok()
			.map(|x| x.parse::<u16>())
			.transpose()?
			.unwrap_or(19090);
		let auth = format!("Bearer {key}");
		let engine = Arc::new(AtomicU8::new(Engine::None as u8));

		let base_cfg = || {
			ureq::Agent::config_builder()
				.proxy(None)
				.max_redirects(0)
				.max_idle_connections(0)
				.timeout_connect(Some(Duration::from_secs(1)))
				.timeout_recv_response(Some(Duration::from_millis(1800)))
		};

		let clash_api = ClashApi {
			port,
			auth: auth.clone(),
			agent: base_cfg()
				.timeout_global(Some(Duration::from_millis(1800)))
				.build()
				.into(),
		};
		let clash_tracker = Arc::new(Mutex::new(ClashTracker::default()));
		{
			let bg_api = clash_api.clone();
			let bg_tracker = clash_tracker.clone();
			let bg_engine = engine.clone();
			thread::Builder::new()
				.name("clash-flows".to_string())
				.spawn(move || {
					loop {
						if Engine::from_u8(bg_engine.load(Ordering::Relaxed)).is_clash() {
							// Do not wipe tracker state on transient API timeouts; apply()
							// detects real proxy restarts via monotonic global counter drops.
							if let Ok(resp) = bg_api.fetch_connections() {
								bg_tracker.lock().unwrap().apply(resp);
							}
							thread::sleep(Duration::from_secs(1));
						} else {
							thread::sleep(Duration::from_millis(500));
						}
					}
				})?;
		}

		let sb_stream_rpc = SingBoxRpc {
			port,
			auth: auth.clone(),
			agent: base_cfg().build().into(),
		};
		let sb_rpc = SingBoxRpc {
			port,
			auth,
			agent: base_cfg()
				.timeout_global(Some(Duration::from_millis(1800)))
				.build()
				.into(),
		};
		let sb_live = Arc::new(Mutex::new(SingBoxLive::default()));
		{
			let bg_rpc = sb_stream_rpc;
			let bg_live = sb_live.clone();
			let bg_engine = engine.clone();
			thread::Builder::new()
				.name("sb-flows".to_string())
				.spawn(move || {
					loop {
						if Engine::from_u8(bg_engine.load(Ordering::Relaxed)) == Engine::SingBox {
							let _ = bg_rpc.stream(&bg_live, &bg_engine);
							bg_live.lock().unwrap().reset();
						}
						thread::sleep(Duration::from_millis(500));
					}
				})?;
		}

		Ok(Self {
			engine,
			clash_api,
			clash_tracker,
			sb_rpc,
			sb_live,
		})
	}

	pub fn seed_clash(&self, engine: Engine, global: [u64; 2], proto_active: [[u64; 2]; 2]) {
		if !engine.is_clash() {
			return;
		}
		let mut tracker = self.clash_tracker.lock().unwrap();
		tracker.seed_session(global, proto_active);
		self.engine.store(engine as u8, Ordering::Release);
	}

	pub fn set_engine(&self, next: Engine) {
		let prev = Engine::from_u8(self.engine.swap(next as u8, Ordering::Relaxed));
		if prev != next {
			self.clash_tracker.lock().unwrap().reset_session();
			self.sb_live.lock().unwrap().reset();
		}
	}

	pub fn sample(&self, engine: Engine) -> Result<Sample> {
		self.set_engine(engine);
		match engine {
			Engine::Concord | Engine::Mihomo => {
				let resp = self.clash_api.fetch_connections()?;
				let mut t = self.clash_tracker.lock().unwrap();
				t.apply(resp);
				t.snapshot().ok_or_else(|| "proxy stats unavailable".into())
			}
			Engine::SingBox => {
				let status: Status = frame(self.sb_rpc.request("SubscribeStatus")?.as_reader())?;
				let current = {
					let mut live = self.sb_live.lock().unwrap();
					live.ready.then(|| live.take())
				};
				let connections = if let Some(c) = current {
					c
				} else {
					let events: Events = frame(self.sb_rpc.request("SubscribeConnections")?.as_reader())?;
					if !events.reset {
						return Err("missing initial connection state".into());
					}
					events
						.events
						.into_iter()
						.filter_map(|e| e.connection)
						.collect()
				};
				parse_singbox(connections, status)
			}
			Engine::None => Err("no active proxy kernel".into()),
		}
	}
}

#[derive(Default, Clone, Debug)]
pub struct PeerLive {
	pub flows: usize,
	pub tcp: usize,
	pub udp: usize,
	pub cum: [u64; 2],
}

pub enum SampleDetail {
	Clash {
		flows: [usize; 2],
		clients: [usize; 2],
		tcp: [usize; 2],
		udp: [usize; 2],
		proto_cum: [[u64; 2]; 2],
		peers: [HashMap<IpAddr, PeerLive>; 2],
	},
	SingBox {
		inbounds: [SingBoxInbound; 2],
	},
}

pub struct Sample {
	pub up: u64,
	pub down: u64,
	pub clients: u64,
	pub tcp: usize,
	pub detail: SampleDetail,
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
	pub ip: String,
	pub flows: usize,
	pub tcp: usize,
	pub udp: usize,
	pub up: Option<f64>,
	pub down: Option<f64>,
	pub sum_up: u64,
	pub sum_down: u64,
	pub total_up: u64,
	pub total_down: u64,
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Protocol {
	pub flows: usize,
	pub clients: Option<usize>,
	pub tcp: Option<usize>,
	pub udp: Option<usize>,
	pub total_up: u64,
	pub total_down: u64,
	pub up: Option<f64>,
	pub down: Option<f64>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub peers: Vec<Peer>,
}

impl Protocol {
	pub fn with_window_peers(&self, win: &HashMap<IpAddr, [u64; 2]>) -> Self {
		let mut out = self.clone();
		let mut by_ip: HashMap<String, Peer> = HashMap::with_capacity(out.peers.len() + win.len());
		for p in out.peers.drain(..) {
			by_ip.insert(p.ip.clone(), p);
		}
		for (ip, &[su, sd]) in win {
			let key = ip.to_string();
			let entry = by_ip.entry(key.clone()).or_insert_with(|| Peer {
				ip: key,
				..Default::default()
			});
			entry.sum_up = su;
			entry.sum_down = sd;
			if entry.total_up < su {
				entry.total_up = su;
			}
			if entry.total_down < sd {
				entry.total_down = sd;
			}
		}
		let mut list: Vec<Peer> = by_ip
			.into_values()
			.filter(|p| p.flows > 0 || p.sum_up > 0 || p.sum_down > 0)
			.collect();
		list.sort_by(|a, b| {
			(b.flows > 0)
				.cmp(&(a.flows > 0))
				.then_with(|| (b.sum_down + b.sum_up).cmp(&(a.sum_down + a.sum_up)))
				.then_with(|| (b.total_down + b.total_up).cmp(&(a.total_down + a.total_up)))
				.then_with(|| a.ip.cmp(&b.ip))
		});
		list.truncate(MAX_PEERS_VIEW);
		out.peers = list;
		out
	}
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Protocols {
	pub hy2: Protocol,
	pub trojan: Protocol,
}

impl Protocols {
	pub fn with_window_peers(&self, win: &[HashMap<IpAddr, [u64; 2]>; 2]) -> Self {
		Self {
			hy2: self.hy2.with_window_peers(&win[0]),
			trojan: self.trojan.with_window_peers(&win[1]),
		}
	}
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
struct Cursor {
	total: [u64; 2],
	active: [u64; 2],
	last_ms: u64,
	edge: [u64; 2],
	#[serde(skip)]
	peer_total: HashMap<IpAddr, [u64; 2]>,
	#[serde(skip)]
	peer_active: HashMap<IpAddr, [u64; 2]>,
	#[serde(skip)]
	peer_edge: HashMap<IpAddr, [u64; 2]>,
}

impl Cursor {
	#[allow(clippy::too_many_arguments)]
	fn advance_clash(
		&mut self,
		flows: usize,
		clients: usize,
		tcp: usize,
		udp: usize,
		cum: [u64; 2],
		peers_live: &HashMap<IpAddr, PeerLive>,
		reset: bool,
		dt: Option<f64>,
	) -> (Protocol, HashMap<IpAddr, [u64; 2]>) {
		if reset {
			self.active = [0, 0];
			self.last_ms = 0;
			self.edge = [0, 0];
			self.peer_active.clear();
			self.peer_edge.clear();
		}
		let mut delta = [0u64; 2];
		for i in 0..2 {
			delta[i] = if reset {
				cum[i]
			} else {
				cum[i].saturating_sub(self.active[i])
			};
			self.total[i] = self.total[i].saturating_add(delta[i]);
			self.active[i] = cum[i];
		}
		let rate = |n: u64| dt.map(|s| (n as f64 * 100. / s).round() / 100.);
		let mut peer_deltas: HashMap<IpAddr, [u64; 2]> = HashMap::new();
		let mut peers = Vec::with_capacity(peers_live.len());
		for (&ip, live) in peers_live {
			let prev = self.peer_active.get(&ip).copied().unwrap_or([0, 0]);
			let mut pd = [0u64; 2];
			for i in 0..2 {
				pd[i] = if live.cum[i] < prev[i] {
					live.cum[i]
				} else {
					live.cum[i] - prev[i]
				};
			}
			if self.peer_total.contains_key(&ip) || self.peer_total.len() < MAX_PEERS_TRACKED {
				let tot = self.peer_total.entry(ip).or_default();
				tot[0] = tot[0].saturating_add(pd[0]);
				tot[1] = tot[1].saturating_add(pd[1]);
				self.peer_active.insert(ip, live.cum);
			}
			if pd[0] > 0 || pd[1] > 0 {
				peer_deltas.insert(ip, pd);
			}
			let tot = self.peer_total.get(&ip).copied().unwrap_or([0, 0]);
			peers.push(Peer {
				ip: ip.to_string(),
				flows: live.flows,
				tcp: live.tcp,
				udp: live.udp,
				up: rate(pd[0]),
				down: rate(pd[1]),
				sum_up: 0,
				sum_down: 0,
				total_up: tot[0],
				total_down: tot[1],
			});
		}
		(
			Protocol {
				flows,
				clients: Some(clients),
				tcp: Some(tcp),
				udp: Some(udp),
				total_up: self.total[0],
				total_down: self.total[1],
				up: rate(delta[0]),
				down: rate(delta[1]),
				peers,
			},
			peer_deltas,
		)
	}

	fn advance_singbox(
		&mut self,
		inbound: &SingBoxInbound,
		reset: bool,
		dt: Option<f64>,
	) -> (Protocol, HashMap<IpAddr, [u64; 2]>) {
		if reset {
			let saved_total = self.total;
			let saved_peer_total = std::mem::take(&mut self.peer_total);
			*self = Self {
				total: saved_total,
				peer_total: saved_peer_total,
				..Self::default()
			};
		}
		let mut active = [0u64; 2];
		let mut closed = [0u64; 2];
		let mut edge = [0u64; 2];
		let mut ip_live: HashMap<IpAddr, (usize, usize, usize)> = HashMap::new();
		let mut ip_active: HashMap<IpAddr, [u64; 2]> = HashMap::new();
		let mut ip_closed: HashMap<IpAddr, [u64; 2]> = HashMap::new();
		let mut ip_edge: HashMap<IpAddr, [u64; 2]> = HashMap::new();
		let conns = &inbound.connections;
		let last = conns
			.iter()
			.map(|c| c.closed_at)
			.max()
			.unwrap_or(0)
			.max(self.last_ms);
		for c in conns {
			let ip = c.source.parse::<SocketAddr>().ok().map(|a| a.ip());
			if c.closed_at == 0
				&& let Some(ip) = ip
			{
				let cnt = ip_live.entry(ip).or_default();
				cnt.0 += 1;
				match c.network.as_str() {
					"tcp" => cnt.1 += 1,
					"udp" => cnt.2 += 1,
					_ => {}
				}
			}
			for (i, n) in [c.up, c.down].into_iter().enumerate() {
				if c.closed_at == 0 {
					active[i] = active[i].saturating_add(n);
					if let Some(ip) = ip
						&& (ip_active.contains_key(&ip) || ip_active.len() < MAX_PEERS_TRACKED)
					{
						let e = ip_active.entry(ip).or_default();
						e[i] = e[i].saturating_add(n);
					}
				} else if c.closed_at > self.last_ms {
					closed[i] = closed[i].saturating_add(n);
					if let Some(ip) = ip
						&& (ip_closed.contains_key(&ip) || ip_closed.len() < MAX_PEERS_TRACKED)
					{
						let e = ip_closed.entry(ip).or_default();
						e[i] = e[i].saturating_add(n);
					}
				} else if c.closed_at == self.last_ms {
					edge[i] = edge[i].saturating_add(n);
					if let Some(ip) = ip
						&& (ip_edge.contains_key(&ip) || ip_edge.len() < MAX_PEERS_TRACKED)
					{
						let e = ip_edge.entry(ip).or_default();
						e[i] = e[i].saturating_add(n);
					}
				}
			}
		}
		let mut delta = [0u64; 2];
		for i in 0..2 {
			let newly_closed = closed[i].saturating_add(edge[i].saturating_sub(self.edge[i]));
			delta[i] = newly_closed
				.saturating_add(active[i])
				.saturating_sub(self.active[i]);
			self.total[i] = self.total[i].saturating_add(delta[i]);
		}

		let mut seen_ips: HashSet<IpAddr> = HashSet::new();
		seen_ips.extend(ip_live.keys().copied());
		seen_ips.extend(ip_active.keys().copied());
		seen_ips.extend(ip_closed.keys().copied());
		seen_ips.extend(ip_edge.keys().copied());

		let rate = |n: u64| dt.map(|s| (n as f64 * 100. / s).round() / 100.);
		let mut peer_deltas: HashMap<IpAddr, [u64; 2]> = HashMap::new();
		let mut peers = Vec::with_capacity(seen_ips.len());
		for ip in seen_ips {
			let pa = ip_active.get(&ip).copied().unwrap_or([0, 0]);
			let pc = ip_closed.get(&ip).copied().unwrap_or([0, 0]);
			let pe = ip_edge.get(&ip).copied().unwrap_or([0, 0]);
			let prev_a = self.peer_active.get(&ip).copied().unwrap_or([0, 0]);
			let prev_e = self.peer_edge.get(&ip).copied().unwrap_or([0, 0]);
			let mut pd = [0u64; 2];
			for i in 0..2 {
				let nc = pc[i].saturating_add(pe[i].saturating_sub(prev_e[i]));
				pd[i] = nc.saturating_add(pa[i]).saturating_sub(prev_a[i]);
			}
			if self.peer_total.contains_key(&ip) || self.peer_total.len() < MAX_PEERS_TRACKED {
				let tot = self.peer_total.entry(ip).or_default();
				tot[0] = tot[0].saturating_add(pd[0]);
				tot[1] = tot[1].saturating_add(pd[1]);
			}
			if pd[0] > 0 || pd[1] > 0 {
				peer_deltas.insert(ip, pd);
			}
			let (fl, tc, ud) = ip_live.get(&ip).copied().unwrap_or((0, 0, 0));
			let tot = self.peer_total.get(&ip).copied().unwrap_or([0, 0]);
			peers.push(Peer {
				ip: ip.to_string(),
				flows: fl,
				tcp: tc,
				udp: ud,
				up: rate(pd[0]),
				down: rate(pd[1]),
				sum_up: 0,
				sum_down: 0,
				total_up: tot[0],
				total_down: tot[1],
			});
		}

		if last > self.last_ms {
			self.last_ms = last;
			self.edge = [0, 0];
			self.peer_edge.clear();
			for c in conns.iter().filter(|c| c.closed_at == last) {
				self.edge[0] = self.edge[0].saturating_add(c.up);
				self.edge[1] = self.edge[1].saturating_add(c.down);
				if let Ok(addr) = c.source.parse::<SocketAddr>() {
					let ip = addr.ip();
					if self.peer_edge.contains_key(&ip) || self.peer_edge.len() < MAX_PEERS_TRACKED {
						let pe = self.peer_edge.entry(ip).or_default();
						pe[0] = pe[0].saturating_add(c.up);
						pe[1] = pe[1].saturating_add(c.down);
					}
				}
			}
		} else {
			for (old, new) in self.edge.iter_mut().zip(edge) {
				*old = (*old).max(new);
			}
			for (ip, pe) in ip_edge {
				if self.peer_edge.contains_key(&ip) || self.peer_edge.len() < MAX_PEERS_TRACKED {
					let old = self.peer_edge.entry(ip).or_default();
					old[0] = old[0].max(pe[0]);
					old[1] = old[1].max(pe[1]);
				}
			}
		}
		self.active = active;
		self.peer_active = ip_active;
		(
			Protocol {
				flows: inbound.flows,
				clients: Some(inbound.ips.len()),
				tcp: Some(inbound.tcp),
				udp: Some(inbound.udp),
				total_up: self.total[0],
				total_down: self.total[1],
				up: rate(delta[0]),
				down: rate(delta[1]),
				peers,
			},
			peer_deltas,
		)
	}
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Checkpoint([Cursor; 2]);

impl Checkpoint {
	pub fn clash_active(&self) -> [[u64; 2]; 2] {
		[self.0[0].active, self.0[1].active]
	}

	pub fn advance(
		&mut self,
		sample: &Sample,
		reset: bool,
		dt: Option<f64>,
	) -> (Protocols, [HashMap<IpAddr, [u64; 2]>; 2]) {
		match &sample.detail {
			SampleDetail::Clash {
				flows,
				clients,
				tcp,
				udp,
				proto_cum,
				peers,
			} => {
				let (hy2, d0) = self.0[0].advance_clash(
					flows[0],
					clients[0],
					tcp[0],
					udp[0],
					proto_cum[0],
					&peers[0],
					reset,
					dt,
				);
				let (trojan, d1) = self.0[1].advance_clash(
					flows[1],
					clients[1],
					tcp[1],
					udp[1],
					proto_cum[1],
					&peers[1],
					reset,
					dt,
				);
				(Protocols { hy2, trojan }, [d0, d1])
			}
			SampleDetail::SingBox { inbounds } => {
				let (hy2, d0) = self.0[0].advance_singbox(&inbounds[0], reset, dt);
				let (trojan, d1) = self.0[1].advance_singbox(&inbounds[1], reset, dt);
				(Protocols { hy2, trojan }, [d0, d1])
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn mk_clash(id: &str, inbound: &str, net: &str, ip: &str, up: u64, down: u64) -> ClashConn {
		ClashConn {
			id: id.into(),
			metadata: ClashMeta {
				network: net.into(),
				kind: inbound.into(),
				source_ip: ip.into(),
				inbound_name: inbound.into(),
			},
			upload: up,
			download: down,
		}
	}

	fn mk_sb(tag: &str, closed_at: u64, up: u64, down: u64) -> Connection {
		Connection {
			inbound: tag.to_string(),
			network: "tcp".into(),
			source: "192.0.2.14:4421".into(),
			closed_at,
			up,
			down,
		}
	}

	#[test]
	fn clash_splits_protocols_counts_and_reconciles_short_flows() {
		let mut tr = ClashTracker::default();
		tr.apply(ConnectionsResp {
			upload_total: 100,
			download_total: 500,
			connections: Some(vec![
				mk_clash("1", "hy2", "udp", "198.51.100.5", 60, 300),
				mk_clash("2", "trojan", "tcp", "198.51.100.5", 40, 200),
			]),
		});
		let s1 = tr.snapshot().unwrap();
		assert_eq!((s1.up, s1.down, s1.clients, s1.tcp), (100, 500, 1, 1));

		tr.apply(ConnectionsResp {
			upload_total: 155,
			download_total: 675,
			connections: Some(vec![mk_clash("1", "hy2", "udp", "198.51.100.5", 90, 400)]),
		});
		let s2 = tr.snapshot().unwrap();
		let mut cp = Checkpoint::default();
		let (p, deltas) = cp.advance(&s2, true, None);
		assert_eq!((p.hy2.total_up, p.hy2.total_down), (115, 475));
		assert_eq!(
			(p.hy2.flows, p.hy2.clients, p.hy2.udp),
			(1, Some(1), Some(1))
		);
		assert_eq!((p.trojan.total_up, p.trojan.total_down), (40, 200));
		let p_win = p.with_window_peers(&deltas);
		assert_eq!(p_win.hy2.peers.len(), 1);
		assert_eq!(p_win.hy2.peers[0].ip, "198.51.100.5");
		assert_eq!(
			(p_win.hy2.peers[0].sum_up, p_win.hy2.peers[0].sum_down),
			(115, 475)
		);
		assert_eq!(p_win.trojan.peers.len(), 1);
		assert_eq!(
			(p_win.trojan.peers[0].sum_up, p_win.trojan.peers[0].sum_down),
			(40, 200)
		);
	}

	#[test]
	fn clash_caps_overshoot_and_reconciles_next_tick() {
		let mut tr = ClashTracker::default();
		// Single snapshot where per-connection counter raced ahead of uploadTotal/downloadTotal
		tr.apply(ConnectionsResp {
			upload_total: 900,
			download_total: 1800,
			connections: Some(vec![mk_clash(
				"1",
				"hy2",
				"tcp",
				"198.51.100.5",
				1000,
				2000,
			)]),
		});
		let s1 = tr.snapshot().unwrap();
		let SampleDetail::Clash { proto_cum, .. } = s1.detail else {
			panic!("expected clash");
		};
		assert_eq!(proto_cum[0], [900, 1800]);
		assert_eq!(proto_cum[1], [0, 0]);

		// Next tick: global catches up while connection counter stays at 1000/2000
		tr.apply(ConnectionsResp {
			upload_total: 1000,
			download_total: 2000,
			connections: Some(vec![mk_clash(
				"1",
				"hy2",
				"tcp",
				"198.51.100.5",
				1000,
				2000,
			)]),
		});
		let s2 = tr.snapshot().unwrap();
		let SampleDetail::Clash { proto_cum, .. } = s2.detail else {
			panic!("expected clash");
		};
		assert_eq!(proto_cum[0], [1000, 2000]);
		assert_eq!(proto_cum[1], [0, 0]);
	}

	#[test]
	fn clash_monitor_restart_mid_session_never_double_counts() {
		// Before oat-monitor restart: concord ran both hy2 (1400/2800) and trojan (100/200)
		let mut tr1 = ClashTracker::default();
		tr1.apply(ConnectionsResp {
			upload_total: 1500,
			download_total: 3000,
			connections: Some(vec![
				mk_clash("h1", "hy2", "tcp", "198.51.100.1", 1400, 2800),
				mk_clash("t1", "trojan", "tcp", "198.51.100.2", 100, 200),
			]),
		});
		let mut cp = Checkpoint::default();
		let (p1, _) = cp.advance(&tr1.snapshot().unwrap(), false, None);
		assert_eq!((p1.hy2.total_up, p1.hy2.total_down), (1400, 2800));
		assert_eq!((p1.trojan.total_up, p1.trojan.total_down), (100, 200));

		// Simulate oat-monitor restart while concord keeps running (same generation, trojan flow closed)
		let saved = serde_json::to_vec(&cp).unwrap();
		let mut cp: Checkpoint = serde_json::from_slice(&saved).unwrap();
		let mut tr2 = ClashTracker::default();
		tr2.seed_session([1500, 3000], cp.clash_active());
		// concord grew by +50 up / +100 down on h1
		tr2.apply(ConnectionsResp {
			upload_total: 1550,
			download_total: 3100,
			connections: Some(vec![mk_clash(
				"h1",
				"hy2",
				"tcp",
				"198.51.100.1",
				1450,
				2900,
			)]),
		});
		let (p2, deltas) = cp.advance(&tr2.snapshot().unwrap(), false, Some(5.0));
		// hy2 must only gain +50/+100, never re-count 1400 or steal trojan's 100!
		assert_eq!((p2.hy2.total_up, p2.hy2.total_down), (1450, 2900));
		assert_eq!((p2.trojan.total_up, p2.trojan.total_down), (100, 200));
		assert_eq!(p2.hy2.total_up + p2.trojan.total_up, 1550);
		assert_eq!(p2.hy2.total_down + p2.trojan.total_down, 3100);
		// Per-IP window delta must also be capped to the true +50/+100 tick delta (not 1450/2900)
		let ip1: IpAddr = "198.51.100.1".parse().unwrap();
		assert_eq!(deltas[0].get(&ip1).copied(), Some([50, 100]));

		// Even if persisted active slightly overshot (legacy corrupted checkpoint), !reset must not wrap-add
		let mut legacy_cp = Checkpoint::default();
		legacy_cp.0[0].total = [1500, 3000];
		legacy_cp.0[0].active = [1510, 3010];
		let mut tr3 = ClashTracker::default();
		tr3.apply(ConnectionsResp {
			upload_total: 1505,
			download_total: 3005,
			connections: Some(vec![mk_clash(
				"h1",
				"hy2",
				"tcp",
				"198.51.100.1",
				1505,
				3005,
			)]),
		});
		let (p3, _) = legacy_cp.advance(&tr3.snapshot().unwrap(), false, None);
		assert_eq!((p3.hy2.total_up, p3.hy2.total_down), (1500, 3000));
	}

	#[test]
	fn singbox_framing_and_errors() {
		let status: Status = frame(&[0u8, 0, 0, 0, 6, 40, 1, 64, 9, 72, 12][..]).unwrap();
		assert!(status.available);
		assert_eq!((status.up, status.down), (9, 12));
		for b in [
			[128, 0, 0, 0, 1, 1],
			[0, 0, 0, 0, 3, 8],
			[0, 255, 255, 255, 255, 1],
		] {
			assert!(frame::<Status>(&b[..]).is_err());
		}
	}

	#[test]
	fn switching_between_clash_and_singbox_preserves_monotonic_totals() {
		let mut cp = Checkpoint::default();

		// 1. Running concord (Clash)
		let mut tr = ClashTracker::default();
		tr.apply(ConnectionsResp {
			upload_total: 1000,
			download_total: 2000,
			connections: Some(vec![mk_clash(
				"a",
				"hy2",
				"tcp",
				"198.51.100.1",
				1000,
				2000,
			)]),
		});
		let (p1, _) = cp.advance(&tr.snapshot().unwrap(), false, None);
		assert_eq!((p1.hy2.total_up, p1.hy2.total_down), (1000, 2000));

		// 2. Switch to sing-box (gRPC-Web)
		let sb_sample = parse_singbox(
			vec![mk_sb("hy2", 0, 200, 300), mk_sb("trojan", 50, 100, 400)],
			Status {
				available: true,
				up: 300,
				down: 700,
			},
		)
		.unwrap();
		let (p2, _) = cp.advance(&sb_sample, true, None);
		assert_eq!((p2.hy2.total_up, p2.hy2.total_down), (1200, 2300));
		assert_eq!((p2.trojan.total_up, p2.trojan.total_down), (100, 400));
		assert_eq!(p2.hy2.down, None);

		// 3. Reload the saved counters and switch to mihomo (Clash)
		let saved = serde_json::to_vec(&cp).unwrap();
		let mut cp: Checkpoint = serde_json::from_slice(&saved).unwrap();
		tr.reset_session();
		tr.apply(ConnectionsResp {
			upload_total: 50,
			download_total: 80,
			connections: Some(vec![mk_clash("b", "trojan", "tcp", "198.51.100.2", 50, 80)]),
		});
		let (p3, _) = cp.advance(&tr.snapshot().unwrap(), true, None);
		assert_eq!((p3.hy2.total_up, p3.hy2.total_down), (1200, 2300));
		assert_eq!((p3.trojan.total_up, p3.trojan.total_down), (150, 480));
		assert_eq!(p3.trojan.down, None);
	}

	#[test]
	fn singbox_streaming_and_same_ms_closed() {
		let mut live = SingBoxLive::default();
		live.apply(Events {
			reset: true,
			events: vec![Event {
				id: "one".into(),
				connection: Some(mk_sb("hy2", 0, 2, 4)),
				..Default::default()
			}],
		});
		live.apply(Events {
			reset: false,
			events: vec![
				Event {
					id: "one".into(),
					kind: 1,
					up: 20,
					down: 7,
					..Default::default()
				},
				Event {
					id: "short".into(),
					kind: 2,
					connection: Some(mk_sb("trojan", 100, 12, 45)),
					..Default::default()
				},
			],
		});
		let sample = parse_singbox(
			live.take(),
			Status {
				available: true,
				up: 34,
				down: 56,
			},
		)
		.unwrap();
		let mut cp = Checkpoint::default();
		let (p, d) = cp.advance(&sample, false, None);
		assert_eq!((p.hy2.total_up, p.hy2.total_down), (22, 11));
		assert_eq!((p.trojan.total_up, p.trojan.total_down), (12, 45));
		let pw = p.with_window_peers(&d);
		assert_eq!(pw.hy2.peers.len(), 1);
		assert_eq!(pw.hy2.peers[0].ip, "192.0.2.14");
		assert_eq!((pw.hy2.peers[0].sum_up, pw.hy2.peers[0].sum_down), (22, 11));
		assert_eq!(pw.trojan.peers.len(), 1);
		assert_eq!(
			(pw.trojan.peers[0].sum_up, pw.trojan.peers[0].sum_down),
			(12, 45)
		);
	}
}
