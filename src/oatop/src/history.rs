use serde::{Deserialize, Serialize};
use std::{
	collections::{HashMap, VecDeque},
	fs::{self, OpenOptions},
	io::{self, BufRead, BufReader, Write},
	net::IpAddr,
	path::Path,
};

const MAX_BIN_PEERS: usize = 64;

pub const RANGES: [(&str, u64, u64); 4] = [
	("15m", 900, 5),
	("1h", 3600, 20),
	("24h", 86400, 300),
	("7d", 604800, 1800),
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Point {
	pub t: u64,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub since: Option<u64>,
	pub up: u64,
	pub down: u64,
	pub total_up: u64,
	pub total_down: u64,
	pub generation: Option<String>,
	pub protocols: crate::proxy::Checkpoint,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Row {
	pub t: u64,
	pub dt: f64,
	pub up: Option<u64>,
	pub down: Option<u64>,
	pub clients: Option<u64>,
	pub p: Point,
	#[serde(skip)]
	pub peer_deltas: Option<[HashMap<IpAddr, [u64; 2]>; 2]>,
}

impl Point {
	pub fn observe(
		&mut self,
		t: u64,
		generation: Option<String>,
		raw: Option<(u64, u64, u64)>,
	) -> Row {
		let dt = t.saturating_sub(self.t).max(1);
		let (mut up_delta, mut down_delta, mut client_count) = (None, None, None);
		if let Some((up, down, clients)) = raw {
			if self.since.is_none() && t > 0 {
				self.since = Some(t);
			}
			let reset =
				generation.is_some() && self.generation.is_some() && generation != self.generation;
			let du = if reset || up < self.up {
				up
			} else {
				up - self.up
			};
			let dd = if reset || down < self.down {
				down
			} else {
				down - self.down
			};
			self.total_up = self.total_up.saturating_add(du);
			self.total_down = self.total_down.saturating_add(dd);
			// Never turn a reboot or missing data into an instantaneous traffic spike
			if self.t != 0 && !reset && dt <= 15 {
				up_delta = Some(du);
				down_delta = Some(dd);
			}
			self.t = t;
			self.up = up;
			self.down = down;
			self.generation = generation;
			client_count = Some(clients);
		}
		Row {
			t,
			dt: dt as f64,
			up: up_delta,
			down: down_delta,
			clients: client_count,
			p: self.clone(),
			peer_deltas: None,
		}
	}
}

#[derive(Default)]
struct Bin {
	t: u64,
	up: u64,
	down: u64,
	dt: f64,
	clients: u64,
	peers: [HashMap<IpAddr, [u64; 2]>; 2],
}
pub type Samples = Vec<(u64, Option<f64>, Option<f64>)>;
pub struct Window {
	pub label: &'static str,
	pub span: u64,
	pub step: u64,
	bins: VecDeque<Bin>,
}
impl Window {
	pub fn new((label, span, step): (&'static str, u64, u64)) -> Self {
		Self {
			label,
			span,
			step,
			bins: VecDeque::with_capacity((span / step + 2) as usize),
		}
	}
	pub fn add(&mut self, r: &Row) {
		let slot = r.t / self.step * self.step;
		while self.bins.front().is_some_and(|b| b.t + self.span <= slot) {
			self.bins.pop_front();
		}
		if self.bins.back().is_some_and(|b| b.t > slot) {
			return;
		}
		if self.bins.back().is_none_or(|b| b.t != slot) {
			self.bins.push_back(Bin {
				t: slot,
				..Default::default()
			});
		}
		let b = self.bins.back_mut().unwrap();
		if let (Some(u), Some(d)) = (r.up, r.down) {
			b.up += u;
			b.down += d;
			b.dt += r.dt;
		}
		b.clients = b.clients.max(r.clients.unwrap_or(0));
		if let Some(pd) = &r.peer_deltas {
			for i in 0..2 {
				for (&ip, &[du, dd]) in &pd[i] {
					if b.peers[i].contains_key(&ip) || b.peers[i].len() < MAX_BIN_PEERS {
						let e = b.peers[i].entry(ip).or_default();
						e[0] = e[0].saturating_add(du);
						e[1] = e[1].saturating_add(dd);
					}
				}
			}
		}
	}
	pub fn peer_sums(&self) -> [HashMap<IpAddr, [u64; 2]>; 2] {
		let mut out: [HashMap<IpAddr, [u64; 2]>; 2] = [HashMap::new(), HashMap::new()];
		for b in &self.bins {
			for i in 0..2 {
				for (&ip, &[u, d]) in &b.peers[i] {
					if out[i].contains_key(&ip) || out[i].len() < MAX_BIN_PEERS {
						let e = out[i].entry(ip).or_default();
						e[0] = e[0].saturating_add(u);
						e[1] = e[1].saturating_add(d);
					}
				}
			}
		}
		out
	}
	pub fn view(&self) -> (Samples, u64, u64, u64) {
		let (mut up, mut down, mut peak) = (0, 0, 0);
		let pts = self
			.bins
			.iter()
			.map(|b| {
				up += b.up;
				down += b.down;
				peak = peak.max(b.clients);
				let rate = |v: u64| (b.dt > 0.).then(|| (v as f64 * 100. / b.dt).round() / 100.);
				(b.t, rate(b.up), rate(b.down))
			})
			.collect();
		(pts, up, down, peak)
	}
}

pub struct Ledger {
	pub point: Point,
	pub windows: [Window; 4],
	hour: Option<u64>,
}
impl Ledger {
	pub fn open(path: &Path, now: u64) -> io::Result<Self> {
		let mut ledger = Self {
			point: Point::default(),
			windows: RANGES.map(Window::new),
			hour: None,
		};
		let mut logs: Vec<u64> = hours(path)?;
		logs.sort_unstable();
		let last = logs.last().copied();
		for h in logs {
			if h + 169 >= now / 3600 || Some(h) == last {
				ledger.load(&path.join(format!("{h}.jsonl")), now)?;
			}
		}
		Ok(ledger)
	}
	fn load(&mut self, file: &Path, now: u64) -> io::Result<()> {
		let mut reader = BufReader::new(fs::File::open(file)?);
		let mut line = String::new();
		loop {
			line.clear();
			if reader.read_line(&mut line)? == 0 {
				break;
			}
			if line.trim().is_empty() {
				continue;
			}
			let Ok(r) = serde_json::from_str::<Row>(&line) else {
				eprintln!("Ignoring incomplete local sample");
				continue;
			};
			if r.t + 604800 >= now && r.t <= now + 5 {
				for w in &mut self.windows {
					w.add(&r);
				}
			}
			self.point = r.p;
		}
		Ok(())
	}
	pub fn store(&mut self, path: &Path, r: &Row) -> io::Result<()> {
		let hour = r.t / 3600;
		let mut line = serde_json::to_vec(r)?;
		line.push(b'\n');
		let mut file = OpenOptions::new()
			.create(true)
			.append(true)
			.open(path.join(format!("{hour}.jsonl")))?;
		if self.hour != Some(hour) {
			if file.metadata()?.len() > 0 {
				file.write_all(b"\n")?;
			}
			for h in hours(path)? {
				if h + 168 < hour {
					fs::remove_file(path.join(format!("{h}.jsonl")))?;
				}
			}
			self.hour = Some(hour);
		}
		file.write_all(&line)?;
		for w in &mut self.windows {
			w.add(r);
		}
		Ok(())
	}
}
fn hours(path: &Path) -> io::Result<Vec<u64>> {
	Ok(
		fs::read_dir(path)?
			.filter_map(Result::ok)
			.filter_map(|e| e.file_name().to_str()?.strip_suffix(".jsonl")?.parse().ok())
			.collect(),
	)
}

#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn reboot_gap_and_decrease() {
		let mut p = Point::default();
		let mut w = Window::new(RANGES[0]);
		for (t, g, values) in [
			(100, "a", Some((40, 60, 1))),
			(105, "a", Some((45, 85, 2))),
			(110, "a", None),
			(115, "b", Some((10, 90, 1))),
			(120, "b", Some((4, 6, 0))),
			(155, "b", Some((5, 7, 0))),
		] {
			w.add(&p.observe(t, Some(g.to_string()), values));
		}
		assert_eq!(p.total_down, 182);
		let (pts, u, d, c) = w.view();
		assert_eq!((u, d, c), (9, 31, 2));
		assert_eq!(pts[1], (105, Some(1.), Some(5.)));
		assert_eq!(pts.last().unwrap().1, None);
	}
	#[test]
	fn restoring_never_double_counts() {
		let tmp = std::env::temp_dir().join(format!("oat-test-{}", std::process::id()));
		fs::create_dir_all(&tmp).unwrap();
		let mut a = Ledger::open(&tmp, 105).unwrap();
		for t in [100, 105, 110] {
			let row = a.point.observe(t, None, Some((t, t * 3, 1)));
			a.store(&tmp, &row).unwrap();
		}
		let mut b = Ledger::open(&tmp, 115).unwrap();
		let row = b.point.observe(115, None, Some((115, 345, 1)));
		b.store(&tmp, &row).unwrap();
		assert_eq!(b.point.total_down, 345);
		assert_eq!(b.point.since, Some(100));
		assert_eq!(b.windows[0].view().2, 45);
		let row = b.point.observe(2000, None, Some((201, 400, 0)));
		b.store(&tmp, &row).unwrap();
		assert_eq!(b.point.since, Some(100));
		assert_eq!(b.windows[0].view().0.len(), 1);
		fs::remove_file(tmp.join("0.jsonl")).unwrap();
		fs::remove_dir(tmp).unwrap();
	}
}
