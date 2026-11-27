#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, generated::bpf_ktime_get_ns},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use tcpconnmon_common::{
    AF_INET, AF_INET6, ConnEvent, IPPROTO_TCP, TCP_CLOSE, TCP_CLOSE_WAIT, TCP_CLOSING,
    TCP_ESTABLISHED, TCP_FIN_WAIT1, TCP_FIN_WAIT2, TCP_LAST_ACK, TCP_TIME_WAIT,
};

/// Ring buffer used to hand events to userspace without per-event syscalls.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Payload of the `sock:inet_sock_set_state` tracepoint.
///
/// The perf-event context starts with the 8-byte `struct trace_entry`
/// (`common_type`, `common_flags`, `common_preempt_count`, `common_pid`), so
/// the tracepoint fields begin at offset 8. The field order below mirrors
/// `TRACE_EVENT(inet_sock_set_state, ...)` in include/trace/events/sock.h.
#[repr(C)]
struct InetSockSetState {
    skaddr: u64,
    oldstate: i32,
    newstate: i32,
    sport: u16,
    dport: u16,
    family: u16,
    protocol: u16,
    saddr: [u8; 4],
    daddr: [u8; 4],
    saddr_v6: [u8; 16],
    daddr_v6: [u8; 16],
}

const TRACE_ENTRY_SIZE: usize = 8;

/// Only emit events that matter for connection lifecycle tracking.
#[inline(always)]
fn interesting_state(state: u8) -> bool {
    matches!(
        state,
        TCP_ESTABLISHED
            | TCP_FIN_WAIT1
            | TCP_FIN_WAIT2
            | TCP_TIME_WAIT
            | TCP_CLOSE
            | TCP_CLOSE_WAIT
            | TCP_LAST_ACK
            | TCP_CLOSING
    )
}

#[tracepoint]
pub fn tcpconnmon(ctx: TracePointContext) -> u32 {
    match try_tcpconnmon(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_tcpconnmon(ctx: TracePointContext) -> Result<u32, u32> {
    let tp: InetSockSetState = unsafe { ctx.read_at(TRACE_ENTRY_SIZE) }.map_err(|_| 1u32)?;

    let new_state = tp.newstate as u8;
    let family = tp.family as u8;

    if tp.protocol as u8 != IPPROTO_TCP
        || (family != AF_INET && family != AF_INET6)
        || !interesting_state(new_state)
    {
        return Ok(0);
    }

    // The tracepoint stores ports with `ntohs()`, i.e. already in host byte
    // order, but addresses remain in network byte order.
    let mut event = ConnEvent {
        ts_ns: unsafe { bpf_ktime_get_ns() },
        sk_addr: tp.skaddr,
        // The userspace-visible PID is the thread-group id (upper 32 bits).
        pid: (bpf_get_current_pid_tgid() >> 32) as u32,
        old_state: tp.oldstate as u8,
        new_state,
        family,
        protocol: tp.protocol as u8,
        sport: tp.sport,
        dport: tp.dport,
        _reserved: 0,
        saddr: [0; 16],
        daddr: [0; 16],
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    };

    if family == AF_INET {
        event.saddr[..4].copy_from_slice(&tp.saddr);
        event.daddr[..4].copy_from_slice(&tp.daddr);
    } else {
        event.saddr.copy_from_slice(&tp.saddr_v6);
        event.daddr.copy_from_slice(&tp.daddr_v6);
    }

    if let Some(mut entry) = EVENTS.reserve::<ConnEvent>(0) {
        entry.write(event);
        entry.submit(0);
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
