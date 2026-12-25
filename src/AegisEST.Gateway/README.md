# AegisEST.Gateway

HTTPS service exposed to devices.

Available: the EST listener (TLS 1.2 and 1.3) and the operations `/cacerts`, `/csrattrs`, `/simpleenroll` and `/simplereenroll`, with AD CS as the authority. The program only works on Windows, because AD CS cannot be reached from another system. See the [EST flows](../../docs/architecture/est-flows.md) and the [configuration](../../docs/configuration/README.md).
