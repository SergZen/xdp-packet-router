# XDP Packet Router for Constellation

XDP router for pshred UDP packets based on the Aya framework.

The eBPF program:
* Accepts Ethernet/IPv4/UDP packets dynamically calculating the IPv4 header size (IHL).
* Filters inbound traffic by destination UDP port (`9000`).
* Reads the network byte order (big-endian) `proposer_index` from the `PshredHdr` struct at the start of the UDP payload.
* Validates that the extracted `proposer_index` is strictly within the bounds of `MAX_PROPOSERS` (16).
* Redirects matching packets through a `DevMapHash` (`ROUTES`).
* Returns `XDP_PASS` when the packet structure, port, or route mapping does not match, passing it further down the OS network stack.

## Prerequisites

1. stable rust toolchains: `rustup toolchain install stable`
1. nightly rust toolchains: `rustup toolchain install nightly --component rust-src`
1. (if cross-compiling) rustup target: `rustup target add ${ARCH}-unknown-linux-musl`
1. (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
1. bpf-linker: `cargo install bpf-linker` (`--no-default-features` on macOS)

## Build and Run

1. Build the eBPF module and the user-space daemon:
   ```bash
   cargo build --release
   ```

2. Run the router specifying the ingress interface and routing matrix. The `proposer_index` must be strictly less than 16:
   ```bash
   sudo ./target/release/xdp-packet-router \
     --iface eth0 \
     --route 0=eth1 \
     --route 15=eth2
   ```

   *Note: Providing routes via `--route` is mandatory. The application will validate your input boundaries and reject any proposer index greater than or equal to 16 before loading.*

Cargo build scripts are used to automatically build the eBPF correctly and include it in the
program.

## Cross-compiling on macOS

Cross compilation should work on both Intel and Apple Silicon Macs.

```shell
cargo build --package xdp-packet-router --release \
  --target=${ARCH}-unknown-linux-musl \
  --config=target.${ARCH}-unknown-linux-musl.linker=\"rust-lld\"
```
The cross-compiled program `target/${ARCH}-unknown-linux-musl/release/xdp-packet-router` can be
copied to a Linux server or VM and run there.

## License

With the exception of eBPF code, xdp-packet-router is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
