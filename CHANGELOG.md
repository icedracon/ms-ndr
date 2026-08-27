# Changelog

All notable changes to `ms-ndr` will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
project adheres to [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] — 2026-08-27

### Fixed

- Treat zero/one-byte alignment as a no-op instead of panicking on modulo by zero.
- Use checked/saturating decoder position arithmetic so public alignment and length inputs cannot
  overflow or make `remaining()` underflow.
- Reject conformant-varying strings whose `offset + actual_count` exceeds `max_count`.
- Add regression tests for zero alignment, alignment past the buffer and inconsistent varying
  bounds.

## [0.1.1] — 2026-08-14

### Fixed
- **Bounded-alloc preflight in `conformant_varying_wstr`** — `actual × 2`
  is now checked against the remaining decoder buffer before
  `Vec::with_capacity`. Closes a 4 GiB allocation-from-attacker-u32 bug
  that any downstream DCE/RPC-based crate reachable by an untrusted
  server would inherit.
- Regression tests: `wstr_rejects_hostile_actual_count` (`0x7FFF_FFFF`
  input, must reject in < 50 ms) and `wstr_rejects_actual_count_overflow`
  (`u32::MAX`).

### Notes
- Zero API break — patch bump. All 10+ downstream dcerpc-based crates
  are transparently hardened on next rebuild.
- Design pattern for the fix is documented in the internal reference
  "Falcon Rust patterns" (CrowdStrike-published cs_alloc_vec::FixedVec).

## [0.1.0] — 2026-08-06

Initial extraction of NDR marshaling from `dcerpc`. Preserved bit-for-bit
compatibility with prior consumers; `dcerpc` re-exports via a thin shim.

### Added
- `NdrEncoder` / `NdrDecoder` — the pull/push primitives.
- Primitive types: `u8/u16/u32/u64/i32/i64`, `bytes`, `align(n)`.
- NDR pointer marshaling: referent id, unique / ref pointers.
- Conformant / varying / conformant-varying arrays.
- Wide-string helpers (`conformant_varying_wstr`).
- `NdrError` — decoder-side typed error.
- 4 unit tests covering primitive encode / decode round-trip.
