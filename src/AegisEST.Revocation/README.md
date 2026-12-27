# AegisEST.Revocation

Revocation, CRL publication and verification.

Available: reading and verification of complete CRLs and of the delta CRLs that complete them, which decide whether a certificate may be renewed. Revocation is run by `AegisEST.Service`, and publication by `AegisEST.CrlPublisher`. See the [architecture](../../docs/architecture/README.md).
