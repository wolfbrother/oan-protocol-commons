# ML-DSA-44 Step 1 Frozen Profile

This record freezes the protocol and interoperability choices implemented by step 1 of the OAN ML-DSA-44 design. The new capability is not selected by any production configuration or business route in this step.

## Frozen identifiers and encodings

- Signing algorithm: `ML-DSA-44`.
- Data Integrity cryptosuite: `mldsa44-jcs-2024`.
- Public key: 1,312 bytes, prefixed by Multicodec `0x1210` encoded as `90 24`, then encoded as unpadded Base64URL Multibase with prefix `u`. The resulting string is 1,753 ASCII characters.
- Signature: 2,420 bytes, encoded as unpadded Base64URL Multibase with prefix `u`. The resulting `proofValue` is 3,228 ASCII characters.
- Data Integrity input: SHA-256 of the RFC 8785 proof-options serialization followed by SHA-256 of the RFC 8785 unsecured-document serialization.
- A DID-document vector uses the ordered Context suffix `https://w3id.org/security/data-integrity/v2`, `https://w3id.org/security/multikey/v1`. Missing, repeated, reordered, padded, non-URL-safe, wrong-Multicodec and wrong-length values are rejected.

## Dependency decision

Rust uses RustCrypto `ml-dsa` 0.1.2 (Apache-2.0 OR MIT) for FIPS 204 operations. The evaluated `affinidi-data-integrity` 0.10.0 adapter was not retained because its transitive prerelease SM2 dependency upgraded the elliptic-curve stack and failed to compile with OAN's existing SM2 suite. OAN therefore uses the design's permitted thin-adapter fallback: RustCrypto performs all ML-DSA operations while OAN code only assembles and validates the published JCS Data Integrity input.

TypeScript uses `@digitalbazaar/mldsa-multikey` 1.0.0 (BSD-3-Clause), `@noble/post-quantum` 0.6.1 (MIT), and `canonicalize` 5.1.0 (Apache-2.0). The published Digital Bazaar cryptosuite package was evaluated but not retained because version 1.0.0 depends on an unversioned Git branch of `mldsa-multikey`, which prevents a registry-only reproducible lock. The local adapter follows that package's verify-data algorithm and is checked against the frozen cross-language vectors.

The current `npm audit` findings are in the repository's existing `jsonld-signatures`/`undici` dependency path; none is introduced by the ML-DSA packages above. They are not automatically upgraded here because that would alter the established Ed25519 JSON-LD path.

## Frozen fixtures and compatibility boundary

- `test-fixtures/mldsa44/nist-acvp-fips204.json` records the source commit and selected FIPS 204 key-generation and internal-projection verification cases. The test deliberately uses each library's internal-message verification entry because that ACVP file supplies the already formatted FIPS 204 message rather than an application message.
- `test-fixtures/mldsa44/step1-cross-language.json` contains the test-only seed, public Multikey, document and TypeScript proof.
- `test-fixtures/mldsa44/step1-rust-proof.json` contains the Rust proof over the same document.
- The cross-language fixture freezes both JCS serializations, both SHA-256 digests, the 64-byte verification input, and Unicode, number, array-order and optional-value boundaries.
- `test-fixtures/mldsa44/legacy-compatibility-manifest.json` freezes the byte-level SHA-256 of the available Ed25519/SM2 DID, VC, VP and infrastructure-admission fixtures. No standalone resource-package or discovery-result fixture existed before this change, so none was invented or rewritten in step 1.
- Rust verifies the TypeScript proof, TypeScript verifies the Rust proof, and both derive the same public Multikey.
- Both adapters provide a strict raw-JSON parser that rejects decoded duplicate member names, unsafe cross-language integers and excessive nesting before JCS processing. Object-based APIs additionally enforce I-JSON numeric boundaries.
- Existing Ed25519 and SM2 enums, proof formats, Contexts, test fixtures and default configuration remain unchanged. The new protocol enums and Runtime capability contract are separate draft types and are not connected to production routes.

## Fixed-assumption scan

| Assumption | Locations or boundary | Step 1 disposition |
|---|---|---|
| `z` Multibase | Existing Ed25519/SM2 proof and DID parsing | Preserved; ML-DSA has a separate strict `u` decoder. Business dispatch remains unreachable until step 2. |
| 64-byte signature | Existing Ed25519/SM2 proof validation | Preserved; ML-DSA requires exactly 2,420 bytes through its isolated codec. |
| 1,024-character proof limit | Existing VC, VP, signed-request and admission limits | Preserved to avoid changing production traffic; suite-aware limits belong to steps 2 and 3. |
| JWK-only key material | Runtime persistence and traditional identity loaders | Preserved; the draft contract adds a disjoint Multikey branch without changing the active contract. |
| Two-suite branches | DID, VC, VP, signed-request and infrastructure admission | Preserved and recorded as the business-integration work for steps 2 and 3. |

The search outcome is intentionally conservative: step 1 adds an unreachable algorithm/profile implementation and does not widen any active production parser or default.

## Context and platform controls

`contexts/mldsa44/manifest.json` fixes the ordered URL set, local filenames and RFC 8785 canonical SHA-256 values. Rust loads only those compiled local copies and fails on unknown URLs, files or digests. TypeScript verifies the same copies in the interoperability suite; the browser-facing adapter contains neither `node:` imports nor `Buffer` use and performs hashing through Web Crypto.

The OAN Context URL currently serves a website representation rather than a machine JSON Context, so its controlled copy is the already frozen OAN Context used by the existing Rust verifier. Step 1 does not introduce network retrieval into signing or verification.

## Dependency and artifact checks

- Rust lock data fixes `ml-dsa` 0.1.2; TypeScript lock data fixes all three new packages and their transitive versions.
- The ML-DSA implementation comes from RustCrypto and Noble/Digital Bazaar dependencies; the repository contains only encoding, input-construction and provider adapters.
- The browser-facing source check prevents accidental Node-only imports. Full application bundler integration remains a consumer concern until the business integration in step 2.
- No production key or identity material is added. Frozen seeds occur only under `test-fixtures/mldsa44` and tests.
- A pre-change binary-size artifact was not recorded before implementation began, so no retrospective number is fabricated. Current build success and dependency trees are recorded by the commands below; subsequent steps can compare against this point.

## Verification commands

The step is checked with:

```text
cargo test --workspace --all-targets
npm run typecheck
npm test
npm run build
```

Targeted cross-language tests are `oan-crypto/tests/mldsa44_jcs_2024.rs` and `tests/mldsa44-step1.integration.ts`.
