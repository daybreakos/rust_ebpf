mod procfs;

use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    time::Duration,
};

use aya::{Ebpf, maps::RingBuf, programs::TracePoint};
use clap::Parser;
use tcpconnmon_common::{AF_INET, ConnEvent, ConnKey, EventKind, format_ns, state_name};
use tokio::{io::unix::AsyncFd, signal, time::interval};

#[derive(Parser, Debug)]
#[command(
    name = "tcpconnmon",
    version,
    about = "Monitor TCP connections being established and closed in real time with eBPF"
)]
struct Args {
    /// Output format: text (human readable) or json (one JSON object per event).
    #[arg(long, value_name = "FORMAT", default_value = "text", value_parser = ["text", "json"])]
    format: String,

    /// Event kinds to display, comma separated: established,closing,closed (default: all).
    #[arg(long, value_name = "KINDS", default_value = "all")]
    events: String,

    /// Print the current live connection table every N seconds.
    #[arg(long, value_name = "SECONDS")]
    live_interval: Option<u64>,

    /// Do not seed the live table with connections already present in /proc/net/tcp.
    #[arg(long)]
    no_snapshot: bool,
}

#[derive(Clone, Debug)]
struct ConnMeta {
    pid: u32,
    comm: String,
    since_ns: u64,
}

/// Live connection table, indexed both by 4-tuple and by socket address so
/// close events can be matched even when the tuple is no longer identical
/// (e.g. TIME_WAIT sockets).
#[derive(Default)]
struct Tracker {
    by_key: HashMap<ConnKey, ConnMeta>,
    by_sk: HashMap<u64, ConnKey>,
}

impl Tracker {
    fn seed(&mut self, conns: Vec<(ConnKey, u64)>, owners: &HashMap<u64, (u32, String)>) {
        for (key, inode) in conns {
            let (pid, comm) = owners
                .get(&inode)
                .cloned()
                .unwrap_or((0, String::from("?")));
            self.by_key.entry(key).or_insert(ConnMeta {
                pid,
                comm,
                since_ns: 0,
            });
        }
    }

    fn established(&mut self, event: &ConnEvent) {
        let key = event.key();
        let meta = ConnMeta {
            pid: event.pid,
            comm: String::from_utf8_lossy(event.comm_str()).into_owned(),
            since_ns: event.ts_ns,
        };
        self.by_sk.insert(event.sk_addr, key);
        self.by_key.insert(key, meta);
    }

    fn close(&mut self, event: &ConnEvent) {
        let key = event.key();
        if self.by_key.remove(&key).is_none() {
            if let Some(other) = self.by_sk.remove(&event.sk_addr) {
                self.by_key.remove(&other);
            }
        } else {
            self.by_sk.remove(&event.sk_addr);
        }
    }

    fn print_live(&self) {
        let mut rows: Vec<(&ConnKey, &ConnMeta)> = self.by_key.iter().collect();
        rows.sort_by_key(|(key, _)| (key.family, key.saddr, key.sport, key.daddr, key.dport));
        eprintln!("\n--- live TCP connections: {} ---", rows.len());
        for (key, meta) in rows {
            let src = format_endpoint(key.family, &key.saddr, key.sport);
            let dst = format_endpoint(key.family, &key.daddr, key.dport);
            let since = if meta.since_ns == 0 {
                String::from("pre-existing")
            } else {
                format_ns(meta.since_ns)
            };
            eprintln!(
                "  {src:>39} -> {dst:<39} pid={} comm={} since={since}",
                meta.pid, meta.comm
            );
        }
        eprintln!();
    }
}

fn parse_event_filter(s: &str) -> anyhow::Result<HashSet<EventKind>> {
    let mut kinds = HashSet::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("all") {
            kinds.insert(EventKind::Established);
            kinds.insert(EventKind::Closing);
            kinds.insert(EventKind::Closed);
        } else if let Some(kind) = EventKind::parse(part) {
            kinds.insert(kind);
        } else {
            anyhow::bail!("unknown event kind '{part}' (use all, established, closing, closed)");
        }
    }
    Ok(kinds)
}

fn format_addr(family: u8, addr: &[u8]) -> String {
    if family == AF_INET && addr.len() >= 4 {
        format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
    } else {
        let mut bytes = [0u8; 16];
        let n = addr.len().min(16);
        bytes[..n].copy_from_slice(&addr[..n]);
        std::net::Ipv6Addr::from(bytes).to_string()
    }
}

fn format_endpoint(family: u8, addr: &[u8], port: u16) -> String {
    let ip = format_addr(family, addr);
    if family == AF_INET {
        format!("{ip}:{port}")
    } else {
        format!("[{ip}]:{port}")
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_event(event: &ConnEvent, format: &str) {
    let kind = event.kind();
    let src = format_endpoint(event.family, event.src_addr(), event.sport);
    let dst = format_endpoint(event.family, event.dst_addr(), event.dport);
    let comm = String::from_utf8_lossy(event.comm_str());

    if format == "json" {
        println!(
            concat!(
                "{{\"ts_ns\":{},\"time\":\"{}\",\"kind\":\"{}\",\"protocol\":\"tcp\",",
                "\"family\":\"{}\",\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},",
                "\"dport\":{},\"pid\":{},\"comm\":\"{}\",\"old_state\":\"{}\",",
                "\"new_state\":\"{}\",\"sk_addr\":\"0x{:x}\"}}"
            ),
            event.ts_ns,
            format_ns(event.ts_ns),
            kind.as_str(),
            if event.family == AF_INET {
                "inet"
            } else {
                "inet6"
            },
            json_escape(&src),
            json_escape(&dst),
            event.sport,
            event.dport,
            event.pid,
            json_escape(&comm),
            state_name(event.old_state),
            state_name(event.new_state),
            event.sk_addr,
        );
    } else {
        println!(
            "{} {:<11} {:>39} -> {:<39} pid={:<7} comm={}  ({} -> {})",
            format_ns(event.ts_ns),
            kind.as_str(),
            src,
            dst,
            event.pid,
            comm,
            state_name(event.old_state),
            state_name(event.new_state),
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args = Args::parse();
    let wanted = parse_event_filter(&args.events)?;

    // Older kernels use memcg-based accounting, but bumping RLIMIT_MEMLOCK
    // keeps this working on kernels that still use rlimit accounting.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } != 0 {
        log::debug!("failed to raise RLIMIT_MEMLOCK");
    }

    let mut tracker = Tracker::default();
    if !args.no_snapshot {
        let conns = procfs::established_connections();
        let owners = procfs::socket_owners();
        let n = conns.len();
        tracker.seed(conns, &owners);
        eprintln!("seeded {n} already-established TCP connections from /proc");
    }

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/tcpconnmon"
    )))?;

    // Keep the link alive for the whole process; dropping it detaches the
    // tracepoint. The mutable borrow of `ebpf` ends with this block so the
    // ring buffer map can be borrowed below.
    let _link = {
        let program: &mut TracePoint = ebpf
            .program_mut("tcpconnmon")
            .ok_or_else(|| anyhow::anyhow!("program 'tcpconnmon' not found"))?
            .try_into()?;
        program.load()?;
        program.attach("sock", "inet_sock_set_state")?
    };

    // Take ownership of the map so the AsyncFd can be 'static.
    let ring_buf = RingBuf::try_from(
        ebpf.take_map("EVENTS")
            .ok_or_else(|| anyhow::anyhow!("map 'EVENTS' not found"))?,
    )?;
    // SAFETY: the ring buffer owns its map fd and keeps it open/unchanged for
    // as long as the AsyncFd lives.
    let mut async_fd =
        unsafe { AsyncFd::register_with_interest(ring_buf, tokio::io::Interest::READABLE)? };

    if args.format == "text" {
        eprintln!("monitoring sock:inet_sock_set_state (Ctrl-C to stop)");
    }
    io::stdout().flush()?;

    let mut ticker = args
        .live_interval
        .map(|secs| interval(Duration::from_secs(secs.max(1))));
    // Skip the immediate first tick from `interval`.
    if let Some(ticker) = ticker.as_mut() {
        ticker.tick().await;
    }

    loop {
        tokio::select! {
            result = signal::ctrl_c() => {
                result?;
                break;
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                while let Some(item) = guard.get_inner_mut().next() {
                    let Some(event) = ConnEvent::from_bytes(&item) else {
                        log::warn!("dropping malformed ring buffer record");
                        continue;
                    };
                    let kind = event.kind();
                    if !wanted.contains(&kind) {
                        continue;
                    }
                    match kind {
                        EventKind::Established => tracker.established(&event),
                        EventKind::Closing | EventKind::Closed => tracker.close(&event),
                        EventKind::Other => {}
                    }
                    print_event(&event, &args.format);
                }
                guard.clear_ready();
            }
            _ = async {
                match ticker.as_mut() {
                    Some(ticker) => ticker.tick().await,
                    None => std::future::pending().await,
                }
            } => {
                tracker.print_live();
            }
        }
    }

    if args.format == "text" {
        eprintln!(
            "exiting; {} connections still tracked as live",
            tracker.by_key.len()
        );
    }
    Ok(())
}
