use super::{
	RANGES, View, load,
	proxy::{KERNELS, Protocols},
};
use std::{
	fmt::Write as _,
	io::{self, BufRead, BufReader, Read, Write},
	os::unix::net::UnixStream,
	process::Command,
	sync::mpsc,
	thread,
	time::{Duration, Instant},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const PRODUCT_NAME: &str = "OatProxy";
const DOWN: u8 = 81;
const UP: u8 = 177;
const OK: u8 = 78;
const WARN: u8 = 214;
const DIM: u8 = 245;
const LINE: u8 = 240;

pub enum Footer {
	Normal,
	Pick { selected: usize },
	Switching { target: &'static str },
	Notice { text: String, ok: bool },
}

fn width(s: &str) -> usize {
	s.width()
}
fn fit(s: &str, w: usize) -> &str {
	let mut used = 0;
	for (i, ch) in s.char_indices() {
		used += ch.width().unwrap_or(0);
		if used > w {
			return &s[..i];
		}
	}
	s
}
fn bytes(v: f64) -> String {
	let mut n = v;
	let mut i = 0;
	let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
	while n >= 1024. && i + 1 < units.len() {
		n /= 1024.;
		i += 1;
	}
	format!(
		"{} {}",
		format!("{n:.2}")
			.trim_end_matches('0')
			.trim_end_matches('.'),
		units[i]
	)
}
fn rate(v: Option<f64>) -> String {
	v.map(|v| format!("{}/s", bytes(v))).unwrap_or("—".into())
}
fn elapsed(t: u64) -> String {
	match t {
		0..=59 => format!("{t}s"),
		60..=3599 => format!("{}m {}s", t / 60, t % 60),
		3600..=86399 => format!("{}h {}m", t / 3600, t % 3600 / 60),
		_ => format!("{}d {}h", t / 86400, t % 86400 / 3600),
	}
}
fn clock(t: u64, date: bool) -> String {
	let unix = (t + 28800) as _;
	let mut time = std::mem::MaybeUninit::<libc::tm>::uninit();
	if unsafe { libc::gmtime_r(&unix, time.as_mut_ptr()) }.is_null() {
		return "—".into();
	}
	let time = unsafe { time.assume_init() };
	if date {
		format!(
			"{:02}/{:02} {:02}:{:02}",
			time.tm_mon + 1,
			time.tm_mday,
			time.tm_hour,
			time.tm_min
		)
	} else {
		format!("{:02}:{:02}:{:02}", time.tm_hour, time.tm_min, time.tm_sec)
	}
}

struct Line {
	s: String,
	x: usize,
	w: usize,
	color: bool,
}
impl Line {
	fn new(w: usize, color: bool) -> Self {
		Self {
			s: String::new(),
			x: 0,
			w,
			color,
		}
	}
	fn put(&mut self, x: usize, text: &str, c: u8) {
		if x < self.x || x >= self.w {
			return;
		}
		let t = fit(text, self.w - x);
		self.s.push_str(&" ".repeat(x - self.x));
		if self.color && c != 0 {
			if c == 1 {
				self.s.push_str("\x1b[1m");
			} else if c == 2 {
				self.s.push_str("\x1b[1;7;38;5;81m");
			} else {
				let _ = write!(self.s, "\x1b[38;5;{c}m");
			}
			self.s.push_str(t);
			self.s.push_str("\x1b[0m");
		} else {
			self.s.push_str(t);
		}
		self.x = x + width(t);
	}
	fn right(&mut self, text: &str, c: u8) {
		self.put(self.w.saturating_sub(width(text)), text, c);
	}
	fn rule(&mut self) {
		self.put(0, &"─".repeat(self.w), LINE);
	}
}

fn protocol_table(lines: &mut [Line], protocols: &Protocols) {
	let w = lines[0].w;
	let rates = w >= 72;
	let space = w - if rates { 40 } else { 11 };
	let label = if space >= 36 { "Connections" } else { "Conns" };
	let gap = (space - 7 - label.len() - 3 * 4) / 5;
	let conns = 7 + gap;
	let ips = conns + label.len() + gap;
	let tcp = ips + 4 + gap;
	let udp = tcp + 4 + gap;
	for (x, name) in [
		(0, "Inbound"),
		(conns, label),
		(ips, "IPs"),
		(tcp, "TCP"),
		(udp, "UDP"),
	] {
		lines[0].put(x, name, DIM);
	}
	if rates {
		lines[0].put(space, "↓ Download", DIM);
		lines[0].put(space + 14, "↑ Upload", DIM);
	}
	lines[0].put(w - 11, "Total", DIM);
	for (row, (name, p, color)) in lines[1..].iter_mut().zip([
		("HY2", &protocols.hy2, DOWN),
		("Trojan", &protocols.trojan, UP),
	]) {
		row.put(0, name, color);
		row.put(conns, &p.flows.to_string(), 1);
		for (x, count) in [(ips, p.clients), (tcp, p.tcp), (udp, p.udp)] {
			row.put(x, &count.map_or_else(|| "—".into(), |n| n.to_string()), 0);
		}
		if rates {
			row.put(space, &rate(p.down), DOWN);
			row.put(space + 14, &rate(p.up), UP);
		}
		row.put(
			w - 11,
			&bytes(p.total_down.saturating_add(p.total_up) as f64),
			0,
		);
	}
}

fn graph(lines: &mut [Line], d: &View, down: bool) {
	let w = lines[0].w;
	let rows = lines.len() - 1;
	let mut bins = vec![None::<f64>; w];
	let end = d.time / d.step * d.step;
	let start = end.saturating_sub(d.span);
	for &(t, u, v) in &d.points {
		if let Some(n) = if down { v } else { u } {
			let x = ((t.saturating_sub(start) * w as u64 / d.span) as usize).min(w - 1);
			bins[x] = Some(bins[x].unwrap_or(0.).max(n));
		}
	}
	let peak = bins.iter().copied().flatten().reduce(f64::max);
	let (label, color, sum) = if down {
		("↓ Download", DOWN, d.sum_down)
	} else {
		("↑ Upload", UP, d.sum_up)
	};
	lines[0].put(0, &format!("{label}  {}", bytes(sum as f64)), color);
	lines[0].right(&format!("Peak {}", rate(peak)), DIM);
	let glyph = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
	for y in 0..rows {
		let s: String = bins
			.iter()
			.map(|v| match v {
				Some(v) if *v > 0. => {
					let count = (*v / peak.unwrap() * 8. * rows as f64).ceil() as usize;
					glyph[count.saturating_sub((rows - 1 - y) * 8).min(8)]
				}
				Some(_) if y == rows - 1 => '·',
				_ => ' ',
			})
			.collect();
		lines[y + 1].put(0, &s, color);
	}
}

fn draw_footer(line: &mut Line, eng: &str, paused: bool, footer: &Footer) {
	let w = line.w;
	let color = line.color;
	match footer {
		Footer::Pick { selected } => {
			let prefix = if w >= 60 { "Kernel:" } else { "K:" };
			line.put(0, prefix, 1);
			let mut x = width(prefix) + 1;
			for (i, k) in KERNELS.iter().enumerate() {
				let mark = if *k == eng { "*" } else { "" };
				let item = if i == *selected && !color {
					format!("[{k}{mark}]")
				} else {
					format!(" {k}{mark} ")
				};
				let c = if i == *selected {
					2
				} else if *k == eng {
					OK
				} else {
					DIM
				};
				line.put(x, &item, c);
				x += width(&item) + 1;
			}
			if w >= 72 {
				line.right("c/m/s Enter  Esc cancel", DIM);
			} else if w >= 54 {
				line.right("Enter  Esc", DIM);
			}
		}
		Footer::Switching { target } => {
			line.put(0, &format!("Switching kernel → {target} ..."), WARN);
			if w >= 58 {
				line.right("Please wait", DIM);
			}
		}
		Footer::Notice { text, ok } => {
			line.put(0, text, if *ok { OK } else { WARN });
			if w >= 65 {
				line.right("k Kernel  q Quit", DIM);
			}
		}
		Footer::Normal => {
			line.put(
				0,
				if w < 52 {
					"1–4  k Kernel  Space  r  q Quit"
				} else if paused {
					"1–4 Range  k Kernel  Space Resume  r Refresh  q Quit"
				} else {
					"1–4 Range  k Kernel  Space Pause   r Refresh  q Quit"
				},
				DIM,
			);
			if w >= 70 {
				line.right(
					if paused { "Paused" } else { "Every 5s" },
					if paused { WARN } else { OK },
				);
			}
		}
	}
}

#[allow(clippy::too_many_arguments)]
pub fn draw(
	d: Option<&View>,
	range: usize,
	w: usize,
	h: usize,
	paused: bool,
	tty: bool,
	color: bool,
	footer: &Footer,
) -> String {
	if h < 11 || w < 41 {
		return fit("Resize to 41 × 11 or larger. q quits.", w).to_owned();
	}
	let Some(d) = d else {
		return format!("{PRODUCT_NAME} · No data\r\nk kernel  r retry  q quit");
	};
	let mut l: Vec<Line> = (0..h).map(|_| Line::new(w, color)).collect();
	let (state, tint) = if !d.ok {
		("● Offline", WARN)
	} else if paused {
		("● Paused", WARN)
	} else {
		("● Running", OK)
	};
	let eng = d.engine.as_deref().unwrap_or("proxy");
	let host = d.vm.hostname.as_deref().filter(|s| !s.is_empty());
	let name_buf = match host {
		Some(h) if w >= 60 => format!("{h} / {eng}"),
		_ if w >= 60 => format!("{eng}  /  {PRODUCT_NAME}"),
		_ => eng.to_string(),
	};
	let name = name_buf.as_str();
	l[0].put(0, name, 1);
	l[0].put(width(name) + 2, state, tint);
	l[0].right(&format!("{} UTC+8", clock(d.time, false)), DIM);
	l[1].rule();
	let live = format!(
		"{} / {}",
		d.clients.map(|v| v.to_string()).unwrap_or("—".into()),
		d.streams.map(|v| v.to_string()).unwrap_or("—".into())
	);
	let total = bytes(d.total_up.saturating_add(d.total_down) as f64);
	if w >= 66 {
		for (i, (label, value, col)) in [
			("↓ Download", rate(d.down), DOWN),
			("↑ Upload", rate(d.up), UP),
			("Active IPs / TCP", live, OK),
			("Total traffic", total, 1),
		]
		.into_iter()
		.enumerate()
		{
			l[2].put(i * w / 4, label, DIM);
			l[3].put(i * w / 4, fit(&value, w / 4 - 1), col);
		}
	} else {
		l[2].put(0, &format!("↓ {}", rate(d.down)), DOWN);
		l[2].put(w / 2, &format!("↑ {}", rate(d.up)), UP);
		l[3].put(0, fit(&format!("IPs/TCP {live}"), w / 2 - 1), OK);
		l[3].put(w / 2, &format!("Total {total}"), 1);
	}
	let end = h - usize::from(tty);
	let mut y = 4;
	if d.ok
		&& let Some(protocols) = &d.protocols
	{
		if end >= 12 {
			l[y].rule();
			y += 1;
		}
		protocol_table(&mut l[y..y + 3], protocols);
		y += 3;
	}
	if end >= y + 4 {
		l[y].rule();
		y += 1;
	}
	l[y].put(0, "Range", DIM);
	for (i, p) in RANGES.iter().enumerate() {
		let label = if i == range && !color {
			format!("[{} {}]", i + 1, p.0)
		} else {
			format!(" {} {} ", i + 1, p.0)
		};
		l[y].put(6 + i * 8, &label, if i == range { 2 } else { DIM });
	}
	if w >= 65 {
		l[y].right(
			&format!("Peak IPs {}  {}/pt", d.max_clients, elapsed(d.step)),
			DIM,
		);
	}
	y += 1;
	if end >= y + 8 {
		let rows = ((end - y - 6) / 2).min(10);
		graph(&mut l[y..=y + rows], d, true);
		y += rows + 1;
		graph(&mut l[y..=y + rows], d, false);
		y += rows + 1;
		let end = d.time / d.step * d.step;
		l[y].put(0, &clock(end.saturating_sub(d.span), d.span >= 86400), DIM);
		if w >= 62 {
			l[y].put(w / 2 - 8, "Separate scales", DIM);
		}
		l[y].right(&clock(end, d.span >= 86400), DIM);
		y += 1;
	} else {
		l[y].put(0, &format!("Download {}", bytes(d.sum_down as f64)), DOWN);
		l[y].put(w / 2, &format!("Upload {}", bytes(d.sum_up as f64)), UP);
		y += 1;
	}
	if end > y + 1 {
		l[y].rule();
		y += 1;
	}
	let v = &d.vm;
	for (i, (name, pct, c)) in [
		("CPU", v.cpu, DOWN),
		(
			"RAM",
			Some(100. * v.ram as f64 / v.ram_max.max(1) as f64),
			UP,
		),
		(
			"Disk",
			Some(100. * v.disk as f64 / v.disk_max.max(1) as f64),
			OK,
		),
	]
	.into_iter()
	.enumerate()
	{
		let x = w / 3 * i;
		let label = if let Some(p) = pct {
			format!("{name} {p:.1}%")
		} else {
			format!("{name} —")
		};
		l[y].put(x, &label, 0);
		let n = (w / 3).saturating_sub(width(&label) + 3).min(26);
		if n >= 4 {
			let used = (n as f64 * pct.unwrap_or(0.).clamp(0., 100.) / 100.).round() as usize;
			l[y].put(x + width(&label) + 1, &"━".repeat(used), c);
			l[y].put(x + width(&label) + 1 + used, &"─".repeat(n - used), LINE);
		}
	}
	if end > y + 1 {
		l[y + 1].put(
			0,
			&format!(
				"{eng} {}   Up {}",
				v.svc_mem.map(|n| bytes(n as f64)).unwrap_or("—".into()),
				v.svc_seconds.map(elapsed).unwrap_or("—".into())
			),
			DIM,
		);
		if w >= 68 {
			l[y + 1].right(&format!("Host uptime {}", elapsed(v.uptime)), DIM);
		}
	}
	if tty {
		if end > y + 2 {
			l[h - 2].rule();
		}
		draw_footer(&mut l[h - 1], eng, paused, footer);
	}
	let mut out = String::with_capacity(4500);
	for (i, line) in l.iter().enumerate() {
		if tty {
			let _ = write!(out, "\x1b[{};2H{}\x1b[K", i + 1, line.s);
		} else {
			out.push_str(line.s.trim_end());
			out.push('\n');
		}
	}
	out
}

fn switch_via_socket(target: &str) -> Option<Result<(), String>> {
	let sock =
		std::env::var("OAT_KERNEL_SOCK").unwrap_or_else(|_| "/run/oat-kernel/switch.sock".into());
	let mut stream = UnixStream::connect(&sock).ok()?;
	let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
	let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
	if let Err(e) = writeln!(stream, "{target}") {
		return Some(Err(format!("socket write failed: {e}")));
	}
	let mut line = String::new();
	let mut reader = BufReader::new(stream);
	if let Err(e) = reader.read_line(&mut line) {
		return Some(Err(format!("socket read failed: {e}")));
	}
	let v: serde_json::Value = match serde_json::from_str(line.trim()) {
		Ok(v) => v,
		Err(_) => return Some(Err("invalid response from kernel helper".into())),
	};
	if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
		Some(Ok(()))
	} else {
		let msg = v
			.get("error")
			.and_then(|s| s.as_str())
			.unwrap_or("switch failed");
		Some(Err(msg.to_string()))
	}
}

fn switch_kernel(target: &str) -> Result<(), String> {
	if let Some(res) = switch_via_socket(target) {
		return res;
	}
	let bin = std::env::var("OAT_KERNEL_BIN").unwrap_or_else(|_| "/usr/local/bin/oatkernel".into());
	let output = if unsafe { libc::geteuid() } == 0 {
		Command::new(&bin).args(["switch", target]).output()
	} else {
		Command::new("sudo")
			.args(["-n", &bin, "switch", target])
			.output()
	};
	match output {
		Ok(o) if o.status.success() => Ok(()),
		Ok(o) => {
			let stderr = String::from_utf8_lossy(&o.stderr);
			let msg = stderr
				.lines()
				.rev()
				.find(|l| !l.trim().is_empty())
				.unwrap_or("need sudo; run oatkernel switch");
			Err(msg.trim().to_string())
		}
		Err(e) => Err(format!("failed to invoke oatkernel: {e}")),
	}
}

struct Terminal(libc::termios);
impl Terminal {
	fn open() -> io::Result<Self> {
		let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
		if unsafe { libc::tcgetattr(0, original.as_mut_ptr()) } != 0 {
			return Err(io::Error::last_os_error());
		}
		let original = unsafe { original.assume_init() };
		let mut raw = original;
		raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
		raw.c_cc[libc::VMIN] = 1;
		raw.c_cc[libc::VTIME] = 0;
		if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
			return Err(io::Error::last_os_error());
		}
		let guard = Self(original);
		io::stdout().write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J")?;
		Ok(guard)
	}
	fn size() -> (usize, usize) {
		let mut sz = std::mem::MaybeUninit::<libc::winsize>::uninit();
		if unsafe { libc::ioctl(1, libc::TIOCGWINSZ, sz.as_mut_ptr()) } != 0 {
			return (80, 24);
		}
		let s = unsafe { sz.assume_init() };
		(
			(s.ws_col as usize).saturating_sub(2).min(180),
			(s.ws_row as usize).min(35),
		)
	}
}
impl Drop for Terminal {
	fn drop(&mut self) {
		unsafe {
			libc::tcsetattr(0, libc::TCSANOW, &self.0);
		}
		let _ = io::stdout().write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
		let _ = io::stdout().flush();
	}
}

pub fn interactive(mut range: usize) -> Result<(), Box<dyn std::error::Error>> {
	let _tty = Terminal::open()?;
	let mut paused = false;
	let mut data: Option<View> = None;
	let mut loaded_range = None;
	let color = std::env::var_os("NO_COLOR").is_none();
	let mut due = Instant::now();
	let (mut last, mut dirty) = ((0, 0), true);
	let mut esc = 0;
	let mut footer = Footer::Normal;
	let mut notice_until: Option<Instant> = None;
	let mut switch_rx: Option<mpsc::Receiver<(&'static str, Result<(), String>)>> = None;

	let start_switch =
		|target: &'static str,
		 cur_eng: Option<&str>,
		 footer: &mut Footer,
		 notice_until: &mut Option<Instant>,
		 switch_rx: &mut Option<mpsc::Receiver<(&'static str, Result<(), String>)>>| {
			if cur_eng == Some(target) {
				*footer = Footer::Notice {
					text: format!("Already running {target}"),
					ok: true,
				};
				*notice_until = Some(Instant::now() + Duration::from_secs(3));
				return;
			}
			let (tx, rx) = mpsc::channel();
			*footer = Footer::Switching { target };
			*notice_until = None;
			*switch_rx = Some(rx);
			thread::spawn(move || {
				let res = switch_kernel(target);
				let _ = tx.send((target, res));
			});
		};

	loop {
		if let Some(rx) = &switch_rx
			&& let Ok((target, res)) = rx.try_recv()
		{
			switch_rx = None;
			match res {
				Ok(()) => {
					footer = Footer::Notice {
						text: format!("Switched kernel to {target}"),
						ok: true,
					};
					notice_until = Some(Instant::now() + Duration::from_secs(4));
					paused = false;
					due = Instant::now();
				}
				Err(err) => {
					footer = Footer::Notice {
						text: format!("Switch failed: {err}"),
						ok: false,
					};
					notice_until = Some(Instant::now() + Duration::from_secs(5));
				}
			}
			dirty = true;
		}

		if let Some(exp) = notice_until
			&& Instant::now() >= exp
		{
			notice_until = None;
			if matches!(footer, Footer::Notice { .. }) {
				footer = Footer::Normal;
				dirty = true;
			}
		}

		if loaded_range != Some(range) || (!paused && Instant::now() >= due) {
			data = load(range).ok();
			loaded_range = Some(range);
			due = Instant::now() + Duration::from_secs(if switch_rx.is_some() { 1 } else { 5 });
			dirty = true;
		}

		let (w, h) = Terminal::size();
		let mut out = io::stdout().lock();
		if (w, h) != last {
			out.write_all(b"\x1b[2J")?;
			last = (w, h);
			dirty = true;
		}
		if dirty {
			out.write_all(draw(data.as_ref(), range, w, h, paused, true, color, &footer).as_bytes())?;
			out.flush()?;
			dirty = false;
		}
		drop(out);

		let mut fds = [libc::pollfd {
			fd: 0,
			events: libc::POLLIN,
			revents: 0,
		}];
		let wait = if esc != 0 || switch_rx.is_some() {
			150
		} else if paused {
			500
		} else {
			due
				.saturating_duration_since(Instant::now())
				.as_millis()
				.clamp(1, 500) as i32
		};
		let n = unsafe { libc::poll(fds.as_mut_ptr(), 1, wait) };
		if n < 0 {
			let e = io::Error::last_os_error();
			if e.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(e.into());
		}
		if n == 0 {
			if esc == 1 {
				if matches!(footer, Footer::Pick { .. }) {
					footer = Footer::Normal;
					dirty = true;
				} else {
					return Ok(());
				}
			}
			esc = 0;
			continue;
		}
		let mut key = [0u8; 16];
		let got = io::stdin().read(&mut key)?;
		if got == 0 {
			break;
		}
		for &k in &key[..got] {
			if k == 27 {
				esc = 1;
				continue;
			}
			if esc == 1 && k == b'[' {
				esc = 2;
				continue;
			}
			let action = match (esc, k) {
				(2, b'C') => b'l',
				(2, b'D') => b'h',
				(2, _) => 0,
				(_, v) => v,
			};
			esc = 0;

			if matches!(action, 3 | 4) {
				return Ok(());
			}

			if let Footer::Pick { mut selected } = footer {
				let cur_eng = data.as_ref().and_then(|d| d.engine.as_deref());
				match action {
					b'q' | b'Q' => {
						footer = Footer::Normal;
					}
					b'h' => {
						selected = (selected + KERNELS.len() - 1) % KERNELS.len();
						footer = Footer::Pick { selected };
					}
					b'l' => {
						selected = (selected + 1) % KERNELS.len();
						footer = Footer::Pick { selected };
					}
					b'\r' | b'\n' => {
						start_switch(
							KERNELS[selected],
							cur_eng,
							&mut footer,
							&mut notice_until,
							&mut switch_rx,
						);
					}
					b'1' | b'c' | b'C' => {
						start_switch(
							KERNELS[0],
							cur_eng,
							&mut footer,
							&mut notice_until,
							&mut switch_rx,
						);
					}
					b'2' | b'm' | b'M' => {
						start_switch(
							KERNELS[1],
							cur_eng,
							&mut footer,
							&mut notice_until,
							&mut switch_rx,
						);
					}
					b'3' | b's' | b'S' => {
						start_switch(
							KERNELS[2],
							cur_eng,
							&mut footer,
							&mut notice_until,
							&mut switch_rx,
						);
					}
					_ => continue,
				}
				dirty = true;
				continue;
			}

			match action {
				b'q' | b'Q' => return Ok(()),
				b'k' | b'K' if switch_rx.is_none() => {
					let cur = data.as_ref().and_then(|d| d.engine.as_deref());
					let idx = cur
						.and_then(|e| KERNELS.iter().position(|k| *k == e))
						.unwrap_or(0);
					footer = Footer::Pick { selected: idx };
					notice_until = None;
					dirty = true;
					continue;
				}
				b' ' | b'p' => paused = !paused,
				b'1'..=b'4' => {
					range = (action - b'1') as usize;
					paused = false;
				}
				b'h' => {
					range = (range + 3) % 4;
					paused = false;
				}
				b'l' => {
					range = (range + 1) % 4;
					paused = false;
				}
				b'r' | b'R' => paused = false,
				_ => continue,
			}
			due = Instant::now();
			dirty = true;
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::proxy::Protocol;

	#[test]
	fn connection_table_survives_small_windows_and_large_values() {
		let d = View {
			ok: true,
			engine: Some("concord".into()),
			step: 5,
			span: 900,
			protocols: Some(Protocols {
				hy2: Protocol {
					flows: 8192,
					clients: Some(1001),
					tcp: Some(3000),
					udp: Some(5192),
					down: Some(1_048_566.),
					up: Some(1_048_566.),
					total_up: 1_048_566,
					..Default::default()
				},
				trojan: Protocol {
					flows: 2,
					clients: Some(1),
					tcp: Some(2),
					udp: Some(0),
					..Default::default()
				},
			}),
			..Default::default()
		};
		for w in 41..=180 {
			let plain = draw(Some(&d), 0, w, 24, false, false, false, &Footer::Normal);
			let row = |name: &str| {
				plain
					.lines()
					.find(|s| s.starts_with(name))
					.unwrap()
					.split_whitespace()
					.collect::<Vec<_>>()
			};
			let hy2 = row("HY2");
			assert_eq!(&hy2[..5], ["HY2", "8192", "1001", "3000", "5192"]);
			assert_eq!(&row("Trojan")[..5], ["Trojan", "2", "1", "2", "0"]);
			assert!(hy2.ends_with(&["1023.99", "KiB"]));
			if w >= 72 {
				assert_eq!(&hy2[5..9], ["1023.99", "KiB/s", "1023.99", "KiB/s"]);
			}
		}
		for h in 11..=35 {
			let tty = draw(Some(&d), 0, 41, h, false, true, false, &Footer::Normal);
			assert!(tty.contains("HY2") && tty.contains("Trojan") && tty.contains("5192"));
			assert!(tty.contains("CPU") && tty.contains("q Quit"));
		}
	}

	#[test]
	fn sizes_and_kernel_picker_fit_all_widths() {
		let d = View {
			time: 1_797_900_000,
			engine: Some("sing-box".into()),
			span: 900,
			step: 5,
			ok: true,
			protocols: Some(Default::default()),
			points: vec![(1_797_900_000, Some(105.), Some(1200.))],
			..Default::default()
		};
		let footers = [
			Footer::Normal,
			Footer::Pick { selected: 2 },
			Footer::Switching { target: "mihomo" },
			Footer::Notice {
				text: "Switched kernel to mihomo".into(),
				ok: true,
			},
		];
		for w in [40, 41, 45, 50, 60, 65, 66, 72, 80, 100, 154, 180] {
			for h in 10..36 {
				for f in &footers {
					let plain = draw(Some(&d), 0, w, h, false, false, false, f);
					for s in plain.lines() {
						assert!(width(s) <= w, "overflow at w={w} h={h}: {s}");
					}
				}
			}
		}
		assert_eq!(bytes(2048.), "2 KiB");
	}
}
