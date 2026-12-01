# ghostmesh

Serverless P2P Encrypted Mesh & Local-First CRDT Sync Engine in Rust.

## Architecture

- `ghostmesh-core`: Cryptographic identity (Ed25519), E2EE session framing (X25519 + BLAKE3 KDF + ChaCha20-Poly1305), HLC-ordered CRDTs (LWW-Map, OR-Set), and BLAKE3 chunked transfer.
- `ghostmesh-net`: Live P2P encrypted transport, length-prefixed framing, ephemeral X25519+Ed25519 handshake, UDP LAN beacon discovery, and multi-node CRDT sync & file transfer runtime.
- `ghostmesh-cli`: CLI for persistent identity management, fail-closed peer trust, encrypted file transfer, directory CRDT sync, LAN discovery, and live TUI monitoring.

## Identity & Fail-Closed Trust Model

`ghostmesh` stores its persistent Ed25519 seed (`identity.key`) and peer allowlist (`trusted_peers.json`) under `$GHOSTMESH_CONFIG_DIR` (default: `~/.config/ghostmesh`).

Network commands (`listen`, `send`, and `sync --push`) are fail-closed by default: connections from peers not listed in `trusted_peers.json` are rejected unless `--allow-untrusted` is explicitly passed.

```bash
ghostmesh init [--force]               # Initialize or reload persistent Ed25519 identity
ghostmesh trust <peer_id_hex>          # Add a peer ID to trusted_peers.json
ghostmesh untrust <peer_id_hex>        # Remove a peer ID from trusted_peers.json
ghostmesh status [--json]              # Show local peer_id, config_dir, and trust store state
```

## CLI Commands

```bash
ghostmesh keygen                       # Generate an ephemeral Ed25519 peer identity
ghostmesh sim-sync                     # Simulate an encrypted E2EE CRDT sync session
ghostmesh pack <file>                  # Create a BLAKE3 chunked manifest for a file
ghostmesh inspect <manifest> [--json]  # Validate and summarize a chunk manifest
ghostmesh verify <manifest> <source>   # Verify file integrity against a manifest
ghostmesh live-demo                    # Run a live encrypted 2-node CRDT + file transfer demo

ghostmesh listen <addr> [--allow-untrusted] [--out-dir <dir>] [--announce <addr>]
                                       # Listen for encrypted transfers; optionally write to <dir>
                                       # and advertise <addr> via LAN UDP beacons
ghostmesh send <addr> <file> [--allow-untrusted]
                                       # Send a file to a remote node over an encrypted link
ghostmesh sync <dir> [--json] [--push <addr>] [--allow-untrusted]
                                       # Scan <dir> into CRDT sync state and optionally push to <addr>
ghostmesh discover [--timeout-ms N] [--json]
                                       # Discover LAN peers via UDP beacons (default timeout: 1500 ms)
ghostmesh bench [--bytes N] [--json]   # Benchmark BLAKE3, AEAD, and CRDT pipelines
ghostmesh tui [--demo] [--ticks N]     # Launch the live mesh TUI (alias: monitor)
```

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```
