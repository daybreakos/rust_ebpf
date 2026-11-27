# Cross-compiling tcpconnmon

This file documents cross builds of the userspace CLI. No source changes or
`.cargo/config.toml` edits are needed — the target linker is supplied on the
cargo command line with `--config`.

The eBPF object is built separately by the userspace build script via
`aya-build`, always for `bpfel-unknown-none`, and embedded into the binary.
BPF bytecode is architecture-independent, so the same object is used for
x86_64, aarch64-glibc and aarch64-musl builds. You do **not** cross-compile the
eBPF crate for `aarch64`.

## Prerequisites (shared)

1. Stable Rust + nightly with `rust-src` (the nightly toolchain is used by
   `aya-build` to build the eBPF crate with `-Z build-std=core`).
2. `bpf-linker` (`cargo install bpf-linker`).
3. The Rust standard library for the target you want:

```bash
rustup target add aarch64-unknown-linux-gnu    # glibc target
rustup target add aarch64-unknown-linux-musl   # musl target
```

Check what is installed with `rustup target list --installed`.

## aarch64 + glibc (verified working)

On Fedora, install the aarch64 cross compiler and sysroot:

```bash
sudo dnf install gcc-aarch64-linux-gnu aarch64-linux-gnu-glibc
```

Build:

```bash
cd /home/daybian/work/tcpconnmon

cargo build --release \
  --target aarch64-unknown-linux-gnu \
  --config 'target.aarch64-unknown-linux-gnu.linker="aarch64-linux-gnu-gcc"'
```

Binary:

```text
target/aarch64-unknown-linux-gnu/release/tcpconnmon
```

The equivalent using an environment variable instead of `--config` is:

```bash
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --target aarch64-unknown-linux-gnu
```

If you want to build only the CLI crate, add `--package tcpconnmon`:

```bash
cargo build --release \
  --package tcpconnmon \
  --target aarch64-unknown-linux-gnu \
  --config 'target.aarch64-unknown-linux-gnu.linker="aarch64-linux-gnu-gcc"'
```

## aarch64 + musl

The template's musl recipe uses Rust's bundled `lld` as the linker, so no
external cross compiler is required:

```bash
cargo build --release \
  --target aarch64-unknown-linux-musl \
  --config 'target.aarch64-unknown-linux-musl.linker="rust-lld"'
```

Binary:

```text
target/aarch64-unknown-linux-musl/release/tcpconnmon
```

Add `--package tcpconnmon` if you want to restrict the build to the CLI crate.

## Verifying the artifact

```bash
file target/aarch64-unknown-linux-gnu/release/tcpconnmon
file target/aarch64-unknown-linux-musl/release/tcpconnmon
```

Expected: `ELF 64-bit LSB pie executable, ARM aarch64`, dynamically linked
against glibc for the first build and statically linked for the musl build.

## Notes and gotchas

- The glibc binary depends on the glibc version of the sysroot used to build
  it (2.43 on this Fedora 43 host). It must not be newer than the glibc on the
  target machine. The musl build is the more portable option.
- Running the binary on the target still requires root or `CAP_BPF` +
  `CAP_NET_ADMIN` to load and attach the tracepoint.
- `aya-build` overrides `CARGO_ENCODED_RUSTFLAGS` for the nested eBPF build, so
  outer `RUSTFLAGS` aimed at aarch64 do not affect the BPF object.
- If the linker cannot find `libc` for aarch64, install the cross glibc sysroot
  (`aarch64-linux-gnu-glibc` on Fedora) rather than changing the cargo command.
- Build output is written only to `target/`; the project sources are unchanged.
