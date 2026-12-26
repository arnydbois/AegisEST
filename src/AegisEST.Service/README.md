# AegisEST.Service

Hosting and execution.

Available: the control program, which owns the database and answers the gateway. It reads the CRLs, and refuses renewals when none is valid. It revokes the certificates of banned devices, reads the records of the authority, and sends the audit log to a syslog server. See the [configuration](../../docs/configuration/README.md).
