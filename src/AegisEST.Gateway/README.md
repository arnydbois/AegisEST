# AegisEST.Gateway

HTTPS service exposed to devices.

Available: the EST listener (TLS 1.2 and 1.3) and the operations `/cacerts`, `/csrattrs`, `/simpleenroll` and `/simplereenroll`. The program reads its configuration, then stops, because no authority adapter exists yet. See the [EST flows](../../docs/architecture/est-flows.md) and the [configuration](../../docs/configuration/README.md).
