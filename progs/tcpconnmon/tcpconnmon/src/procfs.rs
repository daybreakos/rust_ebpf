//! Best-effort snapshot of connections that were already established before
//! the eBPF program was attached. The eBPF tracepoint only sees future state
//! changes, so reading `/proc/net/tcp{,6}` at startup makes the live view
//! reflect the whole system rather than only new connections.

use std::{collections::HashMap, fs, path::Path};

use tcpconnmon_common::{AF_INET, AF_INET6, ConnKey};

const TCP_ESTABLISHED_HEX: &str = "01";

/// Read established TCP connections from `/proc/net/tcp` and `/proc/net/tcp6`.
///
/// Returns `(key, inode)` pairs. Any line that cannot be parsed is skipped.
pub fn established_connections() -> Vec<(ConnKey, u64)> {
    let mut out = Vec::new();

    for (path, family) in [("/proc/net/tcp", AF_INET), ("/proc/net/tcp6", AF_INET6)] {
        let Ok(contents) = fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[3] != TCP_ESTABLISHED_HEX {
                continue;
            }
            let Some((local_ip, local_port)) = fields[1].split_once(':') else {
                continue;
            };
            let Some((remote_ip, remote_port)) = fields[2].split_once(':') else {
                continue;
            };
            let Ok(sport) = u16::from_str_radix(local_port, 16) else {
                continue;
            };
            let Ok(dport) = u16::from_str_radix(remote_port, 16) else {
                continue;
            };
            let Ok(inode) = fields[9].parse::<u64>() else {
                continue;
            };

            let key = ConnKey {
                family,
                saddr: parse_addr(local_ip, family),
                sport,
                daddr: parse_addr(remote_ip, family),
                dport,
            };
            out.push((key, inode));
        }
    }

    out
}

/// Map socket inode numbers to the owning process id and command name.
pub fn socket_owners() -> HashMap<u64, (u32, String)> {
    let mut owners = HashMap::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return owners;
    };

    for proc_entry in procs.flatten() {
        let name = proc_entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let fd_dir = Path::new("/proc").join(name).join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = target.to_str() else {
                continue;
            };
            let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim_end()
                .to_owned();
            owners.insert(inode, (pid, comm));
        }
    }

    owners
}

/// `/proc/net/tcp` prints addresses as host-order hex words on little-endian
/// machines. Convert them back to the network byte order used by eBPF events.
fn parse_addr(hex: &str, family: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    if family == AF_INET {
        if let Ok(word) = u32::from_str_radix(hex, 16) {
            addr[..4].copy_from_slice(&word.to_le_bytes());
        }
        return addr;
    }

    for (i, chunk) in hex.as_bytes().chunks(8).enumerate() {
        if i >= 4 {
            break;
        }
        if let Ok(word) = u32::from_str_radix(core::str::from_utf8(chunk).unwrap_or("0"), 16) {
            addr[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    addr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_addresses() {
        // 127.0.0.1 is printed as 0100007F on little-endian systems.
        assert_eq!(&parse_addr("0100007F", AF_INET)[..4], &[127, 0, 0, 1]);
    }

    #[test]
    fn parses_ipv6_addresses() {
        // ::1 is printed as 00000000000000000000000001000000.
        assert_eq!(
            parse_addr("00000000000000000000000001000000", AF_INET6)[15],
            1
        );
    }
}
