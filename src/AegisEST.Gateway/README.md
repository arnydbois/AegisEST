# AegisEST.Gateway

HTTPS service exposed to devices.

Available: the EST listener (TLS 1.2 and 1.3) and the operations `/cacerts`, `/csrattrs`, `/simpleenroll` and `/simplereenroll`, as a library that the tests start. Not yet: the program itself, its configuration and the pipe to the control process. See the [EST flows](../../docs/architecture/est-flows.md).
