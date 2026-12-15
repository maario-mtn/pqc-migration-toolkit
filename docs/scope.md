# Scope of v0.1

Question to answer: *what quantum-vulnerable cryptography do I use, where is it,
and what should I migrate first?*

| Module | In scope | Out of scope |
|---|---|---|
| Code scanner | Python, through the AST: RSA, ECDSA, ECDH, Ed25519, X25519 and DH in the `cryptography` library | Python, through the AST: RSA, ECDSA, ECDH, Ed25519, X25519, DH and loaded keys in the `cryptography` library; MD5 and SHA-1, also in `hashlib` |
| TLS probe | TLS 1.3: support for `X25519MLKEM768`, and the certificate's key and signature | Mass scanning, IP ranges, STARTTLS |
| Prioritisation | Simple rules, each with its reason | Complex scoring |
| Output | Terminal table and CycloneDX 1.6 CBOM | Web dashboard |

## Priorities

| Priority | Applies to |
|---|---|
| High | Key establishment and encryption: data captured today could be decrypted later |
| Medium | Signatures: they can only be forged once a capable quantum computer exists |
| Review | Vulnerable algorithm whose purpose could not be determined |
| Notice | Broken by classical attacks (MD5, SHA-1) |

## Done when

- The scanner is measured on a labelled test set, and its precision and recall are published.
- The probe tells a local hybrid server from a classical one.
- The CBOM validates against the official schema.
- Tests pass in GitHub Actions, and the README explains the limitations.

Migrating a sample application and benchmarking it is planned for v0.2.
