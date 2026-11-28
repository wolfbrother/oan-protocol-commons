<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# oan-credentials

Registration credentials, node authorization credentials, and the shared OAN
VP Profile v1 model.

The VP modules provide deterministic Presentation Request validation, explicit
top-level AND/`oneOf` credential-requirement evaluation, complete VC
presentation models, holder-proof binding, credential policy metadata and
delegation-chain checks. Unsigned construction is separate from production
parsing, which requires a holder proof. Existing OAN-native credential bytes
must be preserved and passed through an explicit adapter before reissuance or
enveloping; the library does not silently rename fields into VCDM v2. These
helpers are stateless: Presentation Request signing, private-key custody,
credential storage, network status resolution, consent and replay persistence
belong to the purpose-constrained Identity Runtime/session path.

VP v1 presents complete credentials. It does not implement selective
disclosure, SD-JWT, BBS proofs or zero-knowledge proofs.
