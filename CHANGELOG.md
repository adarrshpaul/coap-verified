# Changes

No version is on crates.io, npm or PyPI yet.

## Not released

### Added
- Several gateways that work as one, and stores that several functions share (`SecureApp`).
- UDP on Cloudflare Workers, with one Durable Object for each device.
- Q-Block, EDHOC, Group OSCORE, and a server that needs no heap.
- Fuzzing against libcoap, Kani proofs, ETSI tests, simulations and weekly mutation testing.
- Test packets for other CoAP libraries in `vectors`.

### Changed
- **Rust 1.85 is necessary** (before: 1.82). The elliptic curve crate `p256` 0.14 needs it.
- Servers send only small answers until a client proves its address. `verify_addresses` changes that.

### Security
- `p256` 0.14 instead of 0.13, because of
  [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387): operations that should always take the same time
  could depend on secret values. EDHOC and Group OSCORE use this crate.
- 33 faults in our own code: [the list](docs/EVIDENCE.md#what-the-judges-found).

## 0.1.0

The first parser and encoder.
