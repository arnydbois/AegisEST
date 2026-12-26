# AegisEST.CrlPublisher

Host for the publisher on the authority server.

Available: every 30 seconds, it compares the last CRL of the authority with the certificates that the authority has revoked, and asks for a new complete CRL if one is missing. It opens no port and receives nothing from AegisEST. Not yet: delta CRLs, and a check that the copy to each publication location succeeded. See the [configuration](../../docs/configuration/README.md#crl-publisher).
