# tcpconnmon

A Rust/eBPF CLI that reports TCP connections as they are **established** and
**closed**, in real time, on the whole system. It is generated from the
official [`aya-template`] and uses the [Aya] framework for both kernel and
userspace code.

## How it works

- Kernel (`tcpconnmon-ebpf`) attaches to the **`sock:inet_sock_set_state`**
  tracepoint. The kernel fires it on every inet socket state transition and
  already supplies the 4-tuple (IPv4/IPv6 addresses, ports, family, protocol),
  so no fragile hard-coded `struct sock` offsets are needed.
- Only TCP transitions after the handshake are emitted: `ESTABLISHED`,
  `FIN_WAIT1/2`, `CLOSE_WAIT`, `LAST_ACK`, `CLOSING`, `TIME_WAIT` and `CLOSE`.
  They are classified by userspace as `ESTABLISHED`, `CLOSING` or `CLOSED`
  (the latter covers both `TIME_WAIT` and `CLOSE`, because a gracefully
  closed socket often goes through `TIME_WAIT` without a later `CLOSE` event).
- Each event also carries a kernel monotonic timestamp, the PID/comm of the
  task involved, and the `struct sock` address for correlation.
- Events are pushed to userspace through a 1 MiB **BPF ring buffer** and
  printed immediately. Userspace keeps a live-connection table (4-tuple and
  socket address) and can dump it periodically.
- At startup the table is seeded from `/proc/net/tcp{,6}` so connections that
  were already established before the program started are included too.

```
sock:inet_sock_set_state ──> BPF filter ──> BPF_MAP_TYPE_RINGBUF ──> tokio AsyncFd ──> stdout (text/JSON)
```

## Prerequisites

1. Stable Rust toolchain (`rustup toolchain install stable`).
2. Nightly toolchain with `rust-src` (`rustup toolchain install nightly --component rust-src`)
   — used by `aya-build` to build the eBPF crate.
3. `bpf-linker` (`cargo install bpf-linker`).
4. Linux with BTF and the `sock:inet_sock_set_state` tracepoint (kernel >= 4.16).
5. Root or `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_PERFMON` on some kernels) to
   load and attach the program.

## Build

```shell
cargo build --release
```

The userspace build script builds the eBPF object for `bpfel-unknown-none`
and embeds it into the binary, so a single executable is produced at
`target/release/tcpconnmon`.

## Run

```shell
sudo ./target/release/tcpconnmon
```

Example output:

```
seeded 27 already-established TCP connections from /proc
monitoring sock:inet_sock_set_state (Ctrl-C to stop)
13:05:21.412 ESTABLISHED       10.0.0.4:52344 ->            1.1.1.1:443   pid=8123    comm=curl   (SYN_SENT -> ESTABLISHED)
13:05:22.008 CLOSING           10.0.0.4:52344 ->            1.1.1.1:443   pid=8123    comm=curl   (ESTABLISHED -> FIN_WAIT1)
13:05:22.105 CLOSED            10.0.0.4:52344 ->            1.1.1.1:443   pid=0      comm=?       (FIN_WAIT2 -> TIME_WAIT)
```

Useful options:

```shell
# JSON lines, one object per event (handy for jq / log ingestion)
sudo ./target/release/tcpconnmon --format json

# Only establishment and final-close events
sudo ./target/release/tcpconnmon --events established,closed

# Print the current live connection table every 10 seconds (to stderr)
sudo ./target/release/tcpconnmon --live-interval 10

# Skip the /proc snapshot and only report events seen from now on
sudo ./target/release/tcpconnmon --no-snapshot
```

`RUST_LOG=debug` enables loader diagnostics.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `tcpconnmon-ebpf` | eBPF tracepoint program, ring buffer emitter |
| `tcpconnmon-common` | `#[repr(C)]` event format shared by kernel and userspace |
| `tcpconnmon` | CLI: loader, tokio ring-buffer reader, live tracker, `/proc` snapshot |

## Limitations

- The kernel tracepoint field layout is read directly at offset 8 (after the
  8-byte perf `trace_entry` header). It has been stable since the
  `inet_sock_set_state` tracepoint was introduced, but a future kernel that
  reorders those fields would require updating `InetSockSetState` in
  `tcpconnmon-ebpf/src/main.rs`.
- `CLOSING` means *close initiated* (FIN_WAIT/CLOSE_WAIT/etc.); the connection
  may linger until `TIME_WAIT` expires. A `CLOSED` event is emitted when the
  socket reaches `TIME_WAIT` or `CLOSE`, which is usually the earliest
  reliable "connection is gone" signal.
- The `/proc` snapshot attributes PIDs by scanning `/proc/*/fd`; sockets owned
  by processes you cannot inspect are shown with `pid=0 comm=?`.

## License

MIT OR Apache-2.0 for userspace; eBPF code is dual MIT/GPLv2 (see the license
files in the repository root).

[`aya-template`]: https://github.com/aya-rs/aya-template
[Aya]: https://aya-rs.dev
