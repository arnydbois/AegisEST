# AegisEST.Revocation

Revocation, CRL publication and verification.

Available: reading and verification of complete CRLs, which decide whether a certificate may be renewed. Not yet: delta CRLs. Revocation is run by `AegisEST.Service`, and publication by `AegisEST.CrlPublisher`. See the [architecture](../../docs/architecture/README.md).
