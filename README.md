<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Protocol Common

[English](README.md) | [简体中文](README.zh-CN.md)

Common Rust protocol crates for OpenAgenet (OAN), an open infrastructure
project for the Internet of Agents (IoA). This repository holds the reusable
protocol layer behind OAN's DID-based resource identity, W3C VC/VP, resource
packages, infrastructure-node admission, credential lifecycle, governance
events, semantic discovery, and service-to-service security.

It is the compatibility center of the OAN implementation. Service repositories
depend on the same identifier rules, canonicalization algorithms, wire models,
error codes, and trust bindings, while TypeScript implementations are checked
against the fixtures published here. A protocol change made in this workspace
therefore has a defined path into node services, SDKs, identity components,
operations tooling, and third-party implementations.

The repository is intended for protocol authors, service developers, SDK
maintainers, security reviewers, and operators who need deterministic behavior
across languages. It favors explicit schemas, bounded inputs, stable error
semantics, and reusable validation functions over service-specific shortcuts.

OAN applications normally consume a higher-level SDK or service API. They use
this workspace directly when implementing a compatible node, embedding the Rust
protocol stack, validating cross-language behavior, or extending an existing
cryptosuite without forking the network model.

These crates are shared by the Root, Registrar, Discovery, CDN, Trust Indexer,
SDK, official operations, and future third-party implementations. They should
stay runtime-light and reusable rather than becoming service applications.

## Current Protocol Baseline

The workspace provides runtime-independent protocol building blocks for:

- `did:oan` types, parsing, generation, and validation
- DID Documents and Multikey verification methods
- W3C Verifiable Credentials and Verifiable Presentations
- Data Integrity proofs based on `eddsa-jcs-2022`,
  `oan-sm2-sm3-jcs-2026`, and `mldsa44-jcs-2024`
- RFC 8785 JSON canonicalization, hashing, signing, and verification
- presentation requests, complete-credential VP construction, policy
  evaluation, delegation-chain checks, and replay-resistant bindings
- Root-issued infrastructure authorization credentials and VP-based admission
- registration-credential status, revocation publication, and reissuance models
- trusted invocation envelope structures
- discovery response and resource package models
- capability-tree and semantic recommender helpers
- publication event models for Root-to-CDN distribution
- service-security helpers for signed infrastructure calls
- typed configuration loading, validation, redaction, and source inspection
- Rust clients for OAN service and Identity Runtime calls
- common error types and validation results
- cross-language fixtures for Rust and TypeScript interoperability

Existing Ed25519 and SM2 identities remain valid. ML-DSA-44 is an independent
cryptosuite option and does not change the semantics of existing DIDs, VCs, or
VPs. The protocol layer supports complete-credential presentations; selective
disclosure is not part of the current OAN profile.

The current baseline is organized around four interoperable paths:

- **resource lifecycle**: create an identity, produce registration material,
  verify a resource package, publish a version, and expose it through Discovery;
- **infrastructure trust**: authorize a service node, issue an authorization
  credential, verify its VP, and bind admission to the current connection;
- **credential lifecycle**: issue a credential, expose status, publish a
  revocation notification, and replace it with a newly issued credential;
- **trusted invocation**: bind the caller, target, operation, payload digest,
  nonce, time window, and verification result to one protected exchange.

The crates also provide the lower-level guarantees required by those paths:

- strict algorithm and multicodec dispatch instead of signature-length guesses;
- canonical timestamps, identifiers, digests, and JSON signing inputs;
- bounded presentation, request, configuration, and diagnostic data;
- stable positive and negative fixtures for Rust/TypeScript compatibility;
- redacted diagnostics that preserve actionable error codes without disclosing
  credentials, proofs, keys, bearer values, or protected endpoints.

These capabilities allow OAN modules to share one protocol definition while
remaining separately deployable. A Root, Registrar, Discovery node, identity
component, or SDK can evolve its runtime implementation without redefining the
identity and trust contracts used by the rest of the network.

## Workspace Crates

The current workspace contains:

- `crates/oan-core`: common identifiers, protocol constants, lifecycle enums,
  and shared validation primitives.
- `crates/oan-config`: typed TOML configuration, environment overrides,
  validation, redaction, and effective-configuration inspection.
- `crates/oan-did-oan`: `did:oan` parsing, generation, and subject-code checks.
- `crates/oan-crypto`: algorithm-neutral signing and verification helpers,
  including Ed25519, SM2, and ML-DSA-44.
- `crates/oan-credentials`: VC/VP models, Data Integrity verification,
  presentation policy, and credential lifecycle helpers.
- `crates/oan-bulletin`: on-chain bulletin projection models for governance
  and credential-revocation state shared with the Trust Indexer.
- `crates/oan-package`: ResourcePackage, resource metadata, Root proof, and
  package verification logic.
- `crates/oan-storage`: shared storage abstractions and SQLite/PostgreSQL
  helpers used by service repositories.
- `crates/oan-protocol`: request and response models for current OAN service
  APIs.
- `crates/oan-client`: Rust client helpers for OAN service calls.
- `crates/oan-service-security`: signed service-to-service request helpers.
- `crates/oan-publication-events`: Root/CDN publication event models.
- `crates/oan-runtime-client`: authenticated client contracts for the OAN
  Identity Runtime.
- `crates/oan-semantic-recommender`: capability tree, semantic aliases, and
  registration/discovery assistance logic.

Supporting protocol contexts, schemas, and interoperability fixtures live under
`contexts/`, `schemas/`, and `test-fixtures/`.

## Out of Scope

The common protocol layer should not contain:

- Axum HTTP handlers
- Tokio service orchestration
- SQL database logic
- full Root, Registrar, Discovery, or CDN implementations
- deployment scripts
- business-agent workflows
- UI or CLI application logic

Those belong in organization-owned implementation, SDK, adapter, and deployment
repositories.

## Using the Workspace

Service repositories consume these crates as versioned Rust dependencies. For
local sibling-repository development, use Cargo path overrides in the consuming
workspace rather than copying protocol source into a service repository.

Each publishable crate carries an explicit version. Workspace dependencies use
both `path` and `version` so the crates can be developed together and released
independently.

Protocol changes should include the corresponding positive, negative, and
cross-language fixtures. Changes to DID, VC, VP, admission, or revocation wire
formats must remain aligned with `oan-sdk-ts`.

## Documentation

- [`docs/mldsa44-step1-profile.md`](docs/mldsa44-step1-profile.md): ML-DSA-44
  profile and interoperability choices
- [`schemas/`](schemas/): protocol schemas
- [`test-fixtures/`](test-fixtures/): cross-language DID, VC, VP, admission,
  revocation, and signature fixtures

## Build and Test

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace -j 1
```

## License

This core protocol repository is licensed under `Apache-2.0`. Brand and
official OpenAgenet (OAN) identity rights are reserved separately.
