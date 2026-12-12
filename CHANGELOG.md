# Changelog

All notable changes to this project are documented here. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 the API may still change.

## 0.1.0 - unreleased

First release. A pure-Python port of
[dnssec-prover](https://github.com/TheBlueMatt/dnssec-prover) 0.6.11 that validates
[RFC 9102](https://www.rfc-editor.org/rfc/rfc9102) DNSSEC proofs offline, such as
[BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki) payment instructions.

- `verify_byte_stream(proof, name)` returns, as JSON, the records the name resolves to
  (following CNAME and DNAME), the validity window and the maximum cache TTL, or a fixed error
  code: `invalid`, `unsupported_algorithm`, `validation_count_limited` or
  `Bad name to resolve`.
- Lower-level API: `verify_rr_stream`, `Name`, `Record` and the record types.
- Signature algorithms 8 (RSA/SHA-256), 10 (RSA/SHA-512), 13 (ECDSA P-256) and 14 (ECDSA
  P-384). DS digests SHA-1, SHA-256 and SHA-384, with SHA-1 used only when a zone publishes no
  other. Other algorithms give `unsupported_algorithm`.
- NSEC and NSEC3 proofs of non-existence, and wildcards.
- Trust anchors: the IANA root keys KSK-2017 (tag 20326) and KSK-2024 (tag 38696).
- No runtime dependencies. Requires Python 3.10 or later.
- Gives the same result as dnssec-prover 0.6.11 on every input tested: a corpus of real and
  crafted proofs, mutations of them, and the Project Wycheproof signature vectors. The
  comparison harness lives in `difftest/` and runs in CI.
