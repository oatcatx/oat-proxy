use super::{View, Vm, history::Ledger, now};
use crate::proxy::{Client, Engine, KERNELS};
use std::{
	fs,
	io::Write,
	os::unix::fs::PermissionsExt,
	path::{Path, PathBuf},
	thread,
	time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Default)]
struct HostMeta {
	hostname: Option<String>,
	provider: Option<String>,
	region: Option<String>,
	machine: Option<String>,
	ports: Option<String>,
}

fn env_nonempty(key: &str) -> Option<String> {
	std::env::var(key)
		.ok()
		.map(|s| s.trim().to_string())
		.filter(|s| !s.is_empty())
}

fn read_hostname() -> Option<String> {
	if let Some(h) = env_nonempty("OAT_HOSTNAME") {
		return Some(h);
	}
	if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/hostname") {
		let s = raw.trim();
		if !s.is_empty() {
			return Some(s.to_string());
		}
	}
	let mut buf = [0u8; 256];
	if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
		let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
		if let Ok(s) = std::str::from_utf8(&buf[..end]) {
			let s = s.trim();
			if !s.is_empty() {
				return Some(s.to_string());
			}
		}
	}
	None
}

fn read_dmi_fingerprint() -> String {
	let mut parts = Vec::new();
	for f in [
		"/sys/class/dmi/id/sys_vendor",
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/bios_vendor",
		"/sys/class/dmi/id/board_vendor",
	] {
		if let Ok(s) = fs::read_to_string(f) {
			let t = s.trim();
			if !t.is_empty() {
				parts.push(t.to_ascii_lowercase());
			}
		}
	}
	parts.join(" | ")
}

fn last_segment(raw: &str) -> Option<String> {
	raw
		.trim()
		.rsplit('/')
		.next()
		.map(str::trim)
		.filter(|s| !s.is_empty())
		.map(str::to_string)
}

fn imds_agent() -> ureq::Agent {
	ureq::Agent::config_builder()
		.proxy(None)
		.max_redirects(0)
		.max_idle_connections(0)
		.timeout_connect(Some(Duration::from_millis(400)))
		.timeout_recv_response(Some(Duration::from_millis(600)))
		.timeout_global(Some(Duration::from_millis(900)))
		.build()
		.into()
}

fn imds_get(agent: &ureq::Agent, url: &str, header: Option<(&str, &str)>) -> Option<String> {
	let mut req = agent.get(url).header("Connection", "close");
	if let Some((k, v)) = header {
		req = req.header(k, v);
	}
	let mut resp = req.call().ok()?;
	if resp.status() != 200 {
		return None;
	}
	let body = resp.body_mut().read_to_string().ok()?;
	let trimmed = body.trim();
	if trimmed.is_empty() || trimmed.len() > 256 || trimmed.contains('<') {
		return None;
	}
	Some(trimmed.to_string())
}

fn detect_vendor_from_dmi(dmi: &str) -> Option<&'static str> {
	if dmi.contains("google") {
		Some("Google Cloud")
	} else if dmi.contains("amazon") || dmi.contains("ec2") {
		Some("AWS")
	} else if dmi.contains("microsoft corporation") && dmi.contains("virtual machine") {
		Some("Azure")
	} else if dmi.contains("alibaba") {
		Some("Alibaba Cloud")
	} else if dmi.contains("tencent") {
		Some("Tencent Cloud")
	} else if dmi.contains("oracle") {
		Some("Oracle Cloud")
	} else if dmi.contains("digitalocean") {
		Some("DigitalOcean")
	} else if dmi.contains("vultr") {
		Some("Vultr")
	} else if dmi.contains("hetzner") {
		Some("Hetzner")
	} else if dmi.contains("linode") || dmi.contains("akamai") {
		Some("Linode")
	} else if dmi.contains("scaleway") {
		Some("Scaleway")
	} else if dmi.contains("ovh") {
		Some("OVHcloud")
	} else if dmi.contains("qemu")
		|| dmi.contains("kvm")
		|| dmi.contains("bochs")
		|| dmi.contains("xen")
		|| dmi.contains("vmware")
		|| dmi.contains("openstack")
	{
		Some("Linux VPS")
	} else {
		None
	}
}

fn detect_cloud(dmi: &str) -> (Option<String>, Option<String>, Option<String>) {
	let vendor = detect_vendor_from_dmi(dmi);
	let agent = imds_agent();
	let (mut region, mut machine) = (None, None);

	match vendor {
		Some("Google Cloud") => {
			let hdr = Some(("Metadata-Flavor", "Google"));
			region = imds_get(
				&agent,
				"http://169.254.169.254/computeMetadata/v1/instance/zone",
				hdr,
			)
			.and_then(|s| last_segment(&s));
			machine = imds_get(
				&agent,
				"http://169.254.169.254/computeMetadata/v1/instance/machine-type",
				hdr,
			)
			.and_then(|s| last_segment(&s));
		}
		Some("AWS") => {
			let token = agent
				.put("http://169.254.169.254/latest/api/token")
				.header("X-aws-ec2-metadata-token-ttl-seconds", "60")
				.header("Connection", "close")
				.send_empty()
				.ok()
				.filter(|r| r.status() == 200)
				.and_then(|mut r| r.body_mut().read_to_string().ok())
				.map(|s| s.trim().to_string())
				.filter(|s| !s.is_empty());
			let hdr = token.as_deref().map(|t| ("X-aws-ec2-metadata-token", t));
			region = imds_get(
				&agent,
				"http://169.254.169.254/latest/meta-data/placement/availability-zone",
				hdr,
			);
			machine = imds_get(
				&agent,
				"http://169.254.169.254/latest/meta-data/instance-type",
				hdr,
			);
		}
		Some("Azure") => {
			let hdr = Some(("Metadata", "true"));
			region = imds_get(
				&agent,
				"http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01&format=text",
				hdr,
			);
			machine = imds_get(
				&agent,
				"http://169.254.169.254/metadata/instance/compute/vmSize?api-version=2021-02-01&format=text",
				hdr,
			);
		}
		Some("Alibaba Cloud") => {
			region = imds_get(
				&agent,
				"http://100.100.100.200/latest/meta-data/zone-id",
				None,
			);
			machine = imds_get(
				&agent,
				"http://100.100.100.200/latest/meta-data/instance/instance-type",
				None,
			);
		}
		Some("Tencent Cloud") => {
			region = imds_get(
				&agent,
				"http://169.254.0.23/latest/meta-data/placement/zone",
				None,
			);
			machine = imds_get(
				&agent,
				"http://169.254.0.23/latest/meta-data/instance/instance-type",
				None,
			);
		}
		Some("Oracle Cloud") => {
			let hdr = Some(("Authorization", "Bearer Oracle"));
			region = imds_get(&agent, "http://169.254.169.254/opc/v2/instance/region", hdr);
			machine = imds_get(&agent, "http://169.254.169.254/opc/v2/instance/shape", hdr);
		}
		Some("DigitalOcean") => {
			region = imds_get(&agent, "http://169.254.169.254/metadata/v1/region", None);
		}
		Some("Vultr") => {
			region = imds_get(&agent, "http://169.254.169.254/v1/region/regioncode", None);
		}
		Some("Hetzner") => {
			region = imds_get(
				&agent,
				"http://169.254.169.254/hetzner/v1/metadata/availability-zone",
				None,
			);
		}
		_ => {}
	}

	(vendor.map(str::to_string), region, machine)
}

fn detect_host() -> HostMeta {
	let dmi = read_dmi_fingerprint();
	let (det_provider, det_region, det_machine) = detect_cloud(&dmi);
	HostMeta {
		hostname: read_hostname(),
		provider: env_nonempty("OAT_PROVIDER")
			.or(det_provider)
			.or_else(|| Some("Linux Host".into())),
		region: env_nonempty("OAT_REGION").or(det_region),
		machine: env_nonempty("OAT_MACHINE").or(det_machine),
		ports: env_nonempty("PROXY_PORT").map(|port| format!("UDP + TCP {port}")),
	}
}

#[derive(serde::Deserialize)]
struct ActiveFile {
	engine: String,
	pid: i32,
}

fn read_proc_start_ticks(pid: i32) -> Option<u64> {
	let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
	stat
		.rsplit_once(')')?
		.1
		.split_whitespace()
		.nth(19)?
		.parse::<u64>()
		.ok()
}

fn read_proc_rss_bytes(pid: i32) -> Option<u64> {
	let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
	parse_vm_rss_bytes(&status)
}

fn parse_vm_rss_bytes(status: &str) -> Option<u64> {
	status
		.lines()
		.find_map(|l| l.strip_prefix("VmRSS:"))?
		.split_whitespace()
		.next()?
		.parse::<u64>()
		.ok()
		.map(|kb| kb * 1024)
}

fn active_from_file(boot: &str, ticks: u64) -> Option<(Engine, Option<u64>, String, u64)> {
	let path = env_nonempty("OAT_ACTIVE_FILE").unwrap_or_else(|| {
		let rt = env_nonempty("RUNTIME_DIRECTORY")
			.or_else(|| env_nonempty("OAT_RUNTIME_DIR"))
			.unwrap_or_else(|| "/run/oat-monitor".into());
		format!("{rt}/active.json")
	});
	let raw = fs::read_to_string(path).ok()?;
	let info: ActiveFile = serde_json::from_str(&raw).ok()?;
	let engine = Engine::from_name(Some(info.engine.as_str()));
	if engine == Engine::None || info.pid <= 0 {
		return None;
	}
	let start = read_proc_start_ticks(info.pid)?;
	let mem = read_proc_rss_bytes(info.pid);
	Some((
		engine,
		mem,
		format!("{boot}/{}/{}/{start}", info.engine, info.pid),
		start / ticks,
	))
}

fn active_service() -> Option<(Engine, Option<u64>, String, u64)> {
	let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
	let boot = boot.trim();
	let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
	if ticks <= 0 {
		return None;
	}
	let ticks = ticks as u64;
	if let Some(found) = active_from_file(boot, ticks) {
		return Some(found);
	}
	for svc in KERNELS {
		let group = format!("/sys/fs/cgroup/system.slice/{svc}.service");
		let Ok(procs) = fs::read_to_string(format!("{group}/cgroup.procs")) else {
			continue;
		};
		let Some(pid) = procs.lines().next().and_then(|s| s.parse::<i32>().ok()) else {
			continue;
		};
		let Some(start) = read_proc_start_ticks(pid) else {
			continue;
		};
		let mem = fs::read_to_string(format!("{group}/memory.current"))
			.ok()
			.and_then(|s| s.trim().parse().ok())
			.or_else(|| read_proc_rss_bytes(pid));
		return Some((
			Engine::from_name(Some(svc)),
			mem,
			format!("{boot}/{svc}/{pid}/{start}"),
			start / ticks,
		));
	}
	None
}

fn disk() -> (u64, u64) {
	let mut buf = std::mem::MaybeUninit::<libc::statvfs>::uninit();
	if unsafe { libc::statvfs(c"/".as_ptr(), buf.as_mut_ptr()) } != 0 {
		return (0, 1);
	}
	let v = unsafe { buf.assume_init() };
	fn bytes(n: impl Into<u64>, size: u64) -> u64 {
		n.into() * size
	}
	(
		bytes(v.f_blocks - v.f_bfree, v.f_frsize),
		bytes(v.f_blocks, v.f_frsize),
	)
}

fn machine(prev: &mut Option<(u64, u64)>, host: &HostMeta) -> Result<(Vm, Option<String>, Engine)> {
	let raw = fs::read_to_string("/proc/stat")?;
	let data: Vec<u64> = raw
		.lines()
		.next()
		.ok_or("CPU")?
		.split_whitespace()
		.skip(1)
		.take(8)
		.map(str::parse)
		.collect::<std::result::Result<_, _>>()?;
	if data.len() < 5 {
		return Err("short CPU sample".into());
	}
	let (ticks, idle) = (data.iter().sum::<u64>(), data[3] + data[4]);
	let cpu = prev.and_then(|(last, before)| {
		(ticks > last).then(|| {
			((1000. - 1000. * idle.saturating_sub(before) as f64 / (ticks - last) as f64).round() / 10.)
				.clamp(0., 100.)
		})
	});
	*prev = Some((ticks, idle));
	let mem = fs::read_to_string("/proc/meminfo")?;
	let kb = |prefix: &str| {
		mem
			.lines()
			.find_map(|s| s.strip_prefix(prefix))?
			.split_whitespace()
			.next()?
			.parse::<u64>()
			.ok()
	};
	let ram_max = kb("MemTotal:").ok_or("ram")? * 1024;
	let ram = ram_max.saturating_sub(kb("MemAvailable:").ok_or("available")? * 1024);
	let uptime = fs::read_to_string("/proc/uptime")?
		.split('.')
		.next()
		.ok_or("uptime")?
		.parse::<u64>()?;
	let (disk, disk_max) = disk();
	let who = active_service();
	let svc_mem = who.as_ref().and_then(|(_, mem, _, _)| *mem);
	let svc_seconds = who.as_ref().map(|(_, _, _, t)| uptime.saturating_sub(*t));
	let cores = raw
		.lines()
		.filter(|s| s.starts_with("cpu") && s.as_bytes().get(3).is_some_and(|c| c.is_ascii_digit()))
		.count();
	let engine = who.as_ref().map_or(Engine::None, |(e, _, _, _)| *e);
	let generation = who.map(|(_, _, g, _)| g);
	let machine_label = host
		.machine
		.clone()
		.or_else(|| Some(format!("{cores} vCPU · {}", std::env::consts::ARCH)));
	Ok((
		Vm {
			cpu,
			ram,
			ram_max,
			uptime,
			disk,
			disk_max,
			svc_mem,
			svc_seconds,
			cores,
			hostname: host.hostname.clone(),
			provider: host.provider.clone(),
			region: host.region.clone(),
			machine: machine_label,
			ports: host.ports.clone(),
		},
		generation,
		engine,
	))
}

fn save(runtime: &Path, label: &str, v: &View) -> Result<()> {
	let path = runtime.join(format!(".{label}.tmp"));
	let mut file = fs::File::create(&path)?;
	file.write_all(&serde_json::to_vec(v)?)?;
	file.set_permissions(fs::Permissions::from_mode(0o644))?;
	fs::rename(path, runtime.join(format!("{label}.json")))?;
	Ok(())
}

pub fn serve() -> Result<()> {
	let state_base = std::env::var("OAT_STATE_DIR").or_else(|_| std::env::var("STATE_DIRECTORY"))?;
	let path = PathBuf::from(state_base).join("journal");
	let runtime = PathBuf::from(
		std::env::var("RUNTIME_DIRECTORY")
			.or_else(|_| std::env::var("OAT_RUNTIME_DIR"))
			.unwrap_or_else(|_| "/run/oat-monitor".into()),
	);
	fs::create_dir_all(&runtime)?;
	let key_path = std::env::var("CREDENTIALS_DIRECTORY")
		.ok()
		.map(|d| PathBuf::from(d).join("stats"))
		.or_else(|| env_nonempty("OAT_STATS_SECRET_FILE").map(PathBuf::from))
		.unwrap_or_else(|| PathBuf::from("/oat-proxy/config/proxy/stats.secret"));
	let key = fs::read_to_string(key_path)?;
	let client = Client::new(key.trim())?;
	fs::create_dir_all(&path)?;
	let mut db = Ledger::open(&path, now())?;
	let mut last = None;
	let mut next = Instant::now();
	let host = detect_host();
	let kernels: Vec<String> = KERNELS.iter().map(|s| (*s).to_string()).collect();
	let mut seeded_clash = false;

	loop {
		let (vm, generation, engine) = machine(&mut last, &host)?;
		if !seeded_clash {
			seeded_clash = true;
			if engine.is_clash()
				&& generation.is_some()
				&& db.point.generation == generation
				&& (db.point.up > 0 || db.point.down > 0)
			{
				client.seed_clash(
					engine,
					[db.point.up, db.point.down],
					db.point.protocols.clash_active(),
				);
			}
		}
		let sample = client.sample(engine).ok();
		let t = now();
		let proto_adv = sample.as_ref().map(|sample| {
			let p = &mut db.point;
			let gen_changed =
				p.generation.is_some() && generation.is_some() && p.generation != generation;
			let reset = gen_changed || sample.up < p.up || sample.down < p.down;
			let age = t.saturating_sub(p.t);
			let dt = (p.t != 0 && !reset && age <= 15).then_some(age.max(1) as f64);
			p.protocols.advance(sample, reset, dt)
		});
		let (protocols, peer_deltas) = match proto_adv {
			Some((p, d)) => (Some(p), Some(d)),
			None => (None, None),
		};
		let raw = sample.as_ref().map(|s| (s.up, s.down, s.clients));
		let streams = sample.as_ref().map(|s| s.tcp);
		let mut r = db.point.observe(t, generation, raw);
		r.peer_deltas = peer_deltas;
		db.store(&path, &r)?;
		for w in &db.windows {
			let (points, sum_up, sum_down, max_clients) = w.view();
			let win_peers = w.peer_sums();
			let v = View {
				time: t,
				ok: raw.is_some(),
				engine: engine.as_str().map(str::to_string),
				kernels: kernels.clone(),
				up: r.up.map(|n| n as f64 / r.dt),
				down: r.down.map(|n| n as f64 / r.dt),
				clients: r.clients,
				streams,
				protocols: protocols.as_ref().map(|p| p.with_window_peers(&win_peers)),
				total_up: db.point.total_up,
				total_down: db.point.total_down,
				since: db.point.since,
				vm: vm.clone(),
				step: w.step,
				span: w.span,
				points,
				sum_up,
				sum_down,
				max_clients,
			};
			save(&runtime, w.label, &v)?;
		}
		let interval = if raw.is_none() && engine != Engine::None {
			Duration::from_secs(1)
		} else {
			Duration::from_secs(5)
		};
		next += interval;
		if next < Instant::now() {
			next = Instant::now() + Duration::from_secs(1);
		}
		// Sleep in short slices so a kernel switch refreshes the dashboard within ~0.5s
		while Instant::now() < next {
			let rem = next.saturating_duration_since(Instant::now());
			thread::sleep(rem.min(Duration::from_millis(500)));
			let cur_eng = active_service().map_or(Engine::None, |(e, _, _, _)| e);
			if cur_eng != engine && cur_eng != Engine::None {
				next = Instant::now();
				break;
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_cloud_vendors_and_resource_segments() {
		assert_eq!(
			detect_vendor_from_dmi("google | google compute engine"),
			Some("Google Cloud")
		);
		assert_eq!(detect_vendor_from_dmi("amazon ec2"), Some("AWS"));
		assert_eq!(
			detect_vendor_from_dmi("microsoft corporation | virtual machine"),
			Some("Azure")
		);
		assert_eq!(
			detect_vendor_from_dmi("alibaba cloud | alibaba cloud ecs"),
			Some("Alibaba Cloud")
		);
		assert_eq!(
			detect_vendor_from_dmi("qemu | standard pc"),
			Some("Linux VPS")
		);
		assert_eq!(detect_vendor_from_dmi("unknown baremetal"), None);
		assert_eq!(
			last_segment("projects/833387946492/zones/us-west1-a\n"),
			Some("us-west1-a".into())
		);
		assert_eq!(
			last_segment("projects/833387946492/machineTypes/e2-micro"),
			Some("e2-micro".into())
		);
		assert_eq!(
			parse_vm_rss_bytes("Name:\tconcord\nVmRSS:\t   12345 kB\nThreads:\t4\n"),
			Some(12345 * 1024)
		);
		let parsed: ActiveFile = serde_json::from_str(r#"{"engine":"sing-box","pid":42}"#).unwrap();
		assert_eq!((parsed.engine.as_str(), parsed.pid), ("sing-box", 42));
	}
}
