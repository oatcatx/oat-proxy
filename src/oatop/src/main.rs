mod collect;
mod history;
mod proxy;
mod terminal;
use history::{RANGES, Samples};
use serde::{Deserialize, Serialize};
use std::{
	io::IsTerminal,
	time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct Vm {
	cpu: Option<f64>,
	ram: u64,
	ram_max: u64,
	disk: u64,
	disk_max: u64,
	uptime: u64,
	svc_mem: Option<u64>,
	svc_seconds: Option<u64>,
	cores: usize,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	hostname: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	provider: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	region: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	machine: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	ports: Option<String>,
}
#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct View {
	ok: bool,
	time: u64,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	engine: Option<String>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	kernels: Vec<String>,
	up: Option<f64>,
	down: Option<f64>,
	streams: Option<usize>,
	clients: Option<u64>,
	#[serde(default)]
	protocols: Option<proxy::Protocols>,
	total_up: u64,
	total_down: u64,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	since: Option<u64>,
	vm: Vm,
	step: u64,
	span: u64,
	points: Samples,
	sum_up: u64,
	sum_down: u64,
	max_clients: u64,
}
fn now() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_secs()
}
fn runtime_dir() -> String {
	std::env::var("OAT_RUNTIME_DIR").unwrap_or_else(|_| "/run/oat-monitor".into())
}
fn load(i: usize) -> Result<View, Box<dyn std::error::Error>> {
	let d: View = serde_json::from_slice(&std::fs::read(format!(
		"{}/{}.json",
		runtime_dir(),
		RANGES[i].0
	))?)?;
	if d.time.abs_diff(now()) > 20 {
		return Err("Collector data is stale".into());
	}
	Ok(d)
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
	let mut args = std::env::args().skip(1);
	let (mut range, mut once, mut json) = (0, false, false);
	while let Some(s) = args.next() {
		match s.as_str() {
			"--collect" => return collect::serve(),
			"--once" => once = true,
			"--json" => json = true,
			"--range" => {
				let label = args.next().ok_or("Missing time range")?;
				range = RANGES
					.iter()
					.position(|r| r.0 == label)
					.ok_or("Choose a range of 15m, 1h, 24h or 7d")?;
			}
			"-h" | "--help" => {
				println!(
					"oatop [--range 15m|1h|24h|7d] [--once|--json]\nUse 1–4 or left/right arrows to change the range, k to switch kernel, Space to pause/resume, r to refresh, q to quit. Times are UTC+8."
				);
				return Ok(());
			}
			_ => return Err("See oatop --help".into()),
		}
	}
	if json
		|| once
		|| !std::io::stdin().is_terminal()
		|| !std::io::stdout().is_terminal()
		|| std::env::var("TERM").ok().is_none_or(|v| v == "dumb")
	{
		let d = load(range)?;
		if json {
			println!("{}", serde_json::to_string(&d)?);
		} else {
			print!(
				"{}",
				terminal::draw(
					Some(&d),
					range,
					94,
					24,
					false,
					false,
					false,
					&terminal::Footer::Normal,
				)
			);
		}
		if !d.ok {
			return Err("proxy statistics are unavailable".into());
		}
		Ok(())
	} else {
		terminal::interactive(range)
	}
}
fn main() {
	if let Err(e) = run() {
		eprintln!("oatop · {e}");
		std::process::exit(1);
	}
}
