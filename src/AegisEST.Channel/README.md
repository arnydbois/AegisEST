# AegisEST.Channel

Local channel between the gateway and the control process: gRPC over a named pipe on Windows, over a Unix socket elsewhere. It carries only the operations of `IEnrollmentDecisions` and opens no network port.

This module also reads the configuration files and writes the technical log to files. See the [configuration](../../docs/configuration/README.md).
