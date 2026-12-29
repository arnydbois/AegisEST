# Security model

> Validated design. It details the [security rules](../security/README.md). What does not exist yet is listed [at the end](#not-yet).

## Trust boundaries

| Zone | Trust | Contents |
|---|---|---|
| Device network | None | Devices, and anyone who can reach the EST listener |
| Gateway process | Limited | TLS, HTTP and ASN.1 parsing, request identity |
| Control process | High | Decisions, database, API, revocation identity |
| Administration network | Limited | Operators and external tools, authenticated for each request |
| Authority server | Highest | AD CS, authority keys, CRL publisher |

All data that crosses a boundary is checked again on the more trusted side.

## What each compromise allows

| Compromised element | Possible | Not possible |
|---|---|---|
| A device | Renew its own identity | Obtain another identity |
| Gateway | Request certificates within the authority's own policy; read codes in transit; stop the service | Revoke, publish a CRL, lift a ban, change the inventory or audit log |
| Control process | Approve requests, revoke certificates, approve requests pending at the authority | Change the authority's configuration, obtain its keys |
| CRL publisher | Administer the authority | Obtain a non-exportable authority key |
| Operator account | Enroll devices under any name below the accepted domains of the profile, or any name at all if the profile has none; ban devices | Change profiles, authorities, settings or roles; resume the issuance |
| Reader account | Read the inventory | Change anything |

Consequences for the design:

- **The gateway can bypass AegisEST's decisions**, because it holds the right to submit requests. The authority's own policy is therefore mandatory in production. It also limits the names that an operator can give to a device. And unknown certificates are detected by [reading its records](data-model.md#origin-and-link-of-a-certificate).
- **The publisher holds a high privilege**, because AD CS offers no lesser right to publish. It therefore runs on the authority server, which is already at that level, and opens no listening port. It receives no instruction from anyone: it compares the records of the authority with its last CRL. The AegisEST server, which is more exposed, therefore has no way to act on it other than by revoking certificates.
- **The control process combines several responsibilities.** It is not reachable from the device network. Moving revocation to a fourth process remains possible, because the interfaces are already separate. The phase 6 security review will revisit this.

## Technical identities

| Identity | Granted on AD CS | Must not have |
|---|---|---|
| Request | Enroll on the device templates; Request Certificates on the authority | Officer, Administrator, other templates |
| Revocation | Issue and Manage Certificates, limited to the device templates if the lab confirms it is possible | Administrator, Enroll |
| Publication | Manage CA | Officer, Enroll, interactive logon |

- An administrator creates the accounts, templates and rights through a separate procedure. AegisEST never grants itself a right.
- The accounts are not local administrators.

## Authentication

| Caller | Method |
|---|---|
| Device, initial enrollment | Device identifier and single-use code, HTTP Basic over TLS |
| Device, renewal | TLS client certificate |
| Operator | Windows integrated authentication, or name and password checked with Kerberos. Roles come from directory groups |
| External tool | Kerberos or client certificate, with explicit permissions. No long-lived shared token in the first release |
| Gateway to control process | Windows account, through the pipe's access list |

The password typed in the web interface passes through the control process, which was not the case with integrated authentication alone. An intruder who controls this process could read the passwords typed from then on. This is accepted for ease of use, with these limits: TLS only, NTLM never used, no password kept or logged, failed attempts limited below the usual lockout of a domain (4 in 15 minutes for one name, whatever its case and accents), session in a protected cookie and in memory only. Use an account made for AegisEST, not one that administers the domain, or the Windows session.

An account that has two different names in the directory, such as `asmith` and `alice.smith@example.com`, is counted under each of them. Set the lockout of the domain above 8 failures if this matters.

An OpenID Connect provider can be added later behind the same interface. Outside Windows, client certificates replace integrated authentication until then.

## Authorization

Each API operation declares a permission, checked on the server. The web interface has no privilege of its own.

| Permission | Reader | PKI operator | Administrator |
|---|---|---|---|
| Read devices, certificates, CRLs, audit log | Yes | Yes | Yes |
| Manage devices, open enrollments | No | Yes | No |
| Revoke, ban, resume operations | No | Yes | No |
| Reinstate a device | No | Yes, with a second operator if required | No |
| Force CRL publication | No | If granted | No |
| Manage authorities, profiles, roles, settings | No | No | Yes |
| Stop and restart issuance | No | Stop only | Yes |

- One person may hold two roles, but this is visible in the audit log.
- Where a second approval is required, the requester cannot approve their own request.
- Banning never waits for a second approval.

## Emergency operation

- The **issuance stop** makes the gateway answer 503 to enrollments and renewals. Revocation, banning and CRL verification keep working.
- Issuance also stops automatically after a restore. When the audit log can no longer be written, no change and no request is accepted.
- `AegisEST.CLI` provides local recovery commands on the server for when the web interface or directory is unavailable: ban and stop issuance. They require administrator rights on the server and are logged.

## Threats and responses

| Threat | Response |
|---|---|
| A device asks for another identity | Exact names from the inventory, below the accepted domains of the profile, checked by AegisEST and again by the authority |
| Stolen enrollment code | Single use, short life, one device, one profile |
| Replayed request | Codes are consumed; the client proves possession of its key during TLS; a repeated request returns the same certificate |
| Request relayed by an intermediary | TLS server authentication, `tls-unique` over TLS 1.2 |
| Use of a revoked certificate to renew | Inventory checked before the CRL, so revocation applies at once |
| Ban during an issuance | State checked again before delivery |
| Malicious ASN.1 or HTTP input | Size limits before parsing, platform parsers, fuzz tests, isolated gateway |
| Connections opened to block the server | 50 connections for each address, out of 500 for the devices and 200 for the administration. Short time limits for the handshake and the headers |
| Weak request signature | Accepted algorithms listed explicitly. .NET also loads SHA-1 requests, so the algorithm is read and checked separately |
| Attack on the web interface | Same-origin API, anti-forgery protection, strict content security policy, short sessions |
| Alteration of the audit log | Chained events, immediate export to an external collector |
| Altered release | Not yet |

## Audit log

Each event contains: UTC time, event identifier, author (operator, device or service), source address, action, result, reason, certificate serial number and operation identifier.

- Events are append-only, and each one includes the hash of the previous one. This reveals a later change but does not prevent one by whoever controls the server. The copy exported by syslog over TLS is the reference.
- In place: the chained log, with the check and the export by command, the retention period, and syslog over TLS.
- If the collector is unreachable, events wait in the database and an error is written to the log.
- Codes, credentials, private keys and `Authorization` headers are never logged. Tests search the logs for secrets used during the test run.

## Server certificates

The EST listener and the administration listener use separate certificates. Their renewal is documented as a server procedure and does not depend on AegisEST itself, to avoid a circular failure.

## Clocks

Every server must be synchronized. AegisEST refuses a CRL whose date is more than 2 minutes in the future, and raises an alert when a new certificate starts so late that a slow clock would refuse it. The authority should start certificate validity slightly in the past.

## Not yet

These parts of the design do not exist yet. Do not rely on them:

- Check of its own rights by each process at startup. The gateway should refuse to start if its account can revoke or administer: until then, check the rights as the [installation guide](../installation/README.md) says.
- Approval by a second operator, and emergency revocation of a single certificate.
- Automatic stop of the issuance when the CRL has expired. Renewals are already refused without a valid CRL.
- Warnings before the certificates of the servers expire.
- Signed binaries, SHA-256 hashes and software bill of materials, which come with the first release.
