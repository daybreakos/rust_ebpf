#![no_std]

#[cfg(feature = "user")]
extern crate alloc;

use core::mem::size_of;
#[cfg(feature = "user")]
use core::time::Duration;

// Address family values (linux/socket.h).
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

// IPPROTO_TCP (linux/in.h).
pub const IPPROTO_TCP: u8 = 6;

// TCP states (include/net/tcp_states.h).
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_FIN_WAIT1: u8 = 4;
pub const TCP_FIN_WAIT2: u8 = 5;
pub const TCP_TIME_WAIT: u8 = 6;
pub const TCP_CLOSE: u8 = 7;
pub const TCP_CLOSE_WAIT: u8 = 8;
pub const TCP_LAST_ACK: u8 = 9;
pub const TCP_CLOSING: u8 = 11;

/// A connection event emitted by the eBPF program.
///
/// This type is shared verbatim between kernel and userspace. All fields have
/// fixed width and the struct has a natural alignment of 8, matching the
/// alignment guarantees of BPF ring buffer records.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ConnEvent {
    /// Kernel monotonic timestamp, in nanoseconds.
    pub ts_ns: u64,
    /// Kernel address of `struct sock`, useful to correlate events of one socket.
    pub sk_addr: u64,
    /// Thread-group id (the userspace-visible PID) of the task involved.
    pub pid: u32,
    pub old_state: u8,
    pub new_state: u8,
    /// `AF_INET` (2) or `AF_INET6` (10).
    pub family: u8,
    /// `IPPROTO_TCP` (6).
    pub protocol: u8,
    /// Local port, already converted to host byte order by the tracepoint.
    pub sport: u16,
    /// Remote port, already converted to host byte order by the tracepoint.
    pub dport: u16,
    pub _reserved: u16,
    /// Local address in network byte order. For IPv4 only the first 4 bytes are used.
    pub saddr: [u8; 16],
    /// Remote address in network byte order. For IPv4 only the first 4 bytes are used.
    pub daddr: [u8; 16],
    /// NUL-padded `TASK_COMM_LEN` byte array of the current task.
    pub comm: [u8; 16],
}

impl ConnEvent {
    pub const SIZE: usize = size_of::<Self>();

    /// Reinterpret a raw ring buffer record as a `ConnEvent`.
    ///
    /// The read is intentionally unaligned: a ring buffer record is 8-byte
    /// aligned, which is enough for this type, but being defensive here keeps
    /// the parser safe if the record format ever changes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        // SAFETY: every field of `ConnEvent` is a plain integer or byte array,
        // so every bit pattern is a valid value, and `read_unaligned` never
        // creates a reference into `bytes`.
        Some(unsafe { (bytes.as_ptr() as *const Self).read_unaligned() })
    }

    pub fn src_addr(&self) -> &[u8] {
        match self.family {
            AF_INET => &self.saddr[..4],
            _ => &self.saddr[..],
        }
    }

    pub fn dst_addr(&self) -> &[u8] {
        match self.family {
            AF_INET => &self.daddr[..4],
            _ => &self.daddr[..],
        }
    }

    pub fn key(&self) -> ConnKey {
        ConnKey {
            family: self.family,
            saddr: self.saddr,
            sport: self.sport,
            daddr: self.daddr,
            dport: self.dport,
        }
    }

    pub fn kind(&self) -> EventKind {
        match self.new_state {
            TCP_ESTABLISHED => EventKind::Established,
            TCP_FIN_WAIT1 | TCP_FIN_WAIT2 | TCP_CLOSE_WAIT | TCP_LAST_ACK | TCP_CLOSING => {
                EventKind::Closing
            }
            TCP_TIME_WAIT | TCP_CLOSE => EventKind::Closed,
            _ => EventKind::Other,
        }
    }

    pub fn comm_str(&self) -> &[u8] {
        let end = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.comm.len());
        &self.comm[..end]
    }
}

/// Identity of a TCP connection, used by userspace to track live connections.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub family: u8,
    pub saddr: [u8; 16],
    pub sport: u16,
    pub daddr: [u8; 16],
    pub dport: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    Established,
    Closing,
    Closed,
    Other,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Established => "ESTABLISHED",
            Self::Closing => "CLOSING",
            Self::Closed => "CLOSED",
            Self::Other => "STATE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("established") {
            Some(Self::Established)
        } else if s.eq_ignore_ascii_case("closing") {
            Some(Self::Closing)
        } else if s.eq_ignore_ascii_case("closed") {
            Some(Self::Closed)
        } else {
            None
        }
    }
}

pub fn state_name(state: u8) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        13 => "BOUND_INACTIVE",
        _ => "UNKNOWN",
    }
}

/// Format an uptime-style `HH:MM:SS.mmm` string from a monotonic timestamp.
#[cfg(feature = "user")]
pub fn format_ns(ns: u64) -> alloc::string::String {
    let d = Duration::from_nanos(ns);
    let secs = d.as_secs();
    alloc::format!(
        "{:02}:{:02}:{:02}.{:03}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        d.subsec_millis()
    )
}
