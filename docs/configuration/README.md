# Configuration

Each program reads one JSON file, given with `--config`. Without it, the control program reads `control.json` and the gateway reads `gateway.json` in their own folder. Comments are allowed.

An unknown or missing setting stops the program with a message that names it. Some settings can also be [changed from the web interface](#settings-changed-from-the-web-interface). These files contain no secret. Use absolute paths, because a Windows service does not start in its own folder. Complete examples are in [samples](../../samples/README.md).

## Settings changed from the web interface

The *Settings* page of the [web interface](../administration/README.md#web-interface) shows the configuration of the control program. An administrator can change these settings there, without editing the file:

| Setting of `control.json` | In the page |
|---|---|
| `crls`, `deltaCrls` | Addresses of the CRLs. Only `http://` and `https://` addresses can be added, so that nobody can have the program read a file of the server from the network. A path that the program already uses can stay |
| `syslog.server`, `syslog.authorityFile`, `syslog.fingerprint` | Syslog server. The certificates of the authorities are pasted in the page. `syslog.certificate` stays in the file and is still used |
| `auditRetentionDays` | Retention of the audit log |

- The new value is tried first: each CRL is read and verified, and a connection to the syslog server is opened. A value that does not work is not saved.
- It is used after a restart of the control program. Until then, the page shows it as pending.
- It is stored in the database and replaces that of the file from then on. Message 149 of the event log names it at each start. To use the file again, write the same value in the page as in the file.
- A stored value that cannot be used does not stop the program: the file is used instead, and error 150 is written.
- Each change is in the audit log, with the new value.

The other settings are only shown. A mistake in them could close the interface, or give its access to someone else.

## Folders and partitions

The data and the logs each have their own setting. Each can be on any local partition, such as `D:` or `E:`. Without another choice, use the folders of the [installation guide](../installation/README.md#3-prepare-the-server), under `C:\ProgramData\AegisEST`.

| What | Setting | Program |
|---|---|---|
| Database: devices, certificates, audit log. The copy made before each update is written next to it | `database` | Control |
| Technical log | `logs.folder` | Control, gateway and publisher, each in its own file |

| Setting | Meaning |
|---|---|
| `logs.folder` | Optional: absolute path of a folder that receives one text file a day, such as `AegisEST.Service-2026-12-27.log`. The Windows event log still receives the same messages |
| `logs.keptDays` | Days during which a file is kept, from 1 to 3650. 30 by default |

- Each folder must exist, with the right to write for the account of the program and for nobody else but the administrators. AegisEST does not create it, because a new folder may let any user in. A program that cannot use its folder does not start, and says why.
- Do not use a network share. The database would not be reliable there, and a cut would slow down the programs.
- Give the gateway a log folder of its own, so that it cannot change the log of the control program.
- A file stops at 100 MB until the next day, so that repeated requests cannot fill the partition. If the disk fails, the program goes on without its file, then writes how many messages are missing.
- Dates and names of files are in UTC.

To move the data or the logs later, follow the [guide](../administration/README.md#move-the-data-or-the-logs).

## Control program

| Setting | Meaning |
|---|---|
| `database` | Path of the database. It is created if it does not exist, but its folder must exist |
| `logs` | Optional: files of the technical log, see [above](#folders-and-partitions) |
| `channel.address` | Name of the pipe on Windows, path of the socket elsewhere |
| `channel.peerAccount` | Windows only: account of the gateway, the only other account admitted. Without it, both programs must run under the same account |
| `authority.adcs` | AD CS authority that revokes the certificates, written as for the gateway. Windows only. Without it, revocations stay pending |
| `crls` | Addresses of the CRLs, see below. Without them, every renewal is refused |
| `deltaCrls` | Optional: addresses of the delta CRLs, see below |
| `administration` | Optional: administration API, see below |
| `syslog` | Optional: server that receives a copy of the audit log, see below |
| `auditRetentionDays` | Optional: days during which the events of the audit log are kept, see below. Without it, they are never removed |

### Revocation

The control program revokes certificates under its own account, which needs the right *Issue and Manage Certificates* on the authority. This right also allows pending requests to be approved: never give it to the account of the gateway. The control program does not need *Manage CA*.

### CRLs

AegisEST accepts a renewal only if a valid CRL shows that the current certificate is not revoked. The control program reads every address when it starts, then every 10 minutes. It reads them every minute after a failure, or while a revoked certificate is not in the CRL yet. The last verified CRL stays in use until it expires. After that, renewals get HTTP 503 until a new one is available. Enrollments with a code continue.

- Give one address for each issuing authority key: `http://`, `https://`, or the absolute path of a file. LDAP addresses, redirections and proxies are not supported.
- The CRL must be complete and in DER form, with a number and a next update date. It must be signed by an authority of a profile, with ECDSA or RSA PKCS #1 v1.5, and SHA-256, SHA-384 or SHA-512. RSA-PSS and SHA-1 are refused.
- An authority that has renewed its key publishes one CRL for each key. Give both addresses as long as certificates signed with the old key are in use.
- If the authority publishes delta CRLs, their addresses go in `deltaCrls`, written the same way: see [below](#delta-crls). A list given in the wrong setting is refused.
- Only the CRL of the authority that signed the device certificate is checked. To stop trusting an authority, remove it from the profile.

Refused and unreadable CRLs are written to the log.

#### Delta CRLs

A delta CRL holds what has changed since a complete CRL, and is published more often. With it, a certificate revoked directly at the authority is refused sooner. Without `deltaCrls`, it is refused once the next complete CRL is published and read.

```json
"crls": ["http://pki.example.com/example-ca.crl"],
"deltaCrls": ["http://pki.example.com/example-ca+.crl"]
```

- AegisEST does not look for the addresses by itself. On AD CS, the name of the delta CRL usually ends with `+`. IIS refuses this character by default: its request filtering must allow double escaping.
- A delta CRL is verified like a complete one. The complete CRL of the same authority key must have been read, with a number at least equal to the one that the delta CRL names. Otherwise, the delta CRL is refused.
- A delta CRL that is missing, refused or expired does not stop the renewals: the complete CRL still answers. The web interface reports it, and AegisEST tries again every minute.
- A revocation seen in a delta CRL is kept until a newer list replaces it, even after the delta CRL has expired. It is lost if the program restarts and cannot read the delta CRL.

### Administration API

The [API](../api/README.md) and the [web interface](../administration/README.md#web-interface) listen on their own address and port. Open this port to the administration network only.

| Setting | Meaning |
|---|---|
| `administration.listen` | IP address and port, such as `192.0.2.1:8444` |
| `administration.certificate` | Certificate of the server, with the same settings as [`certificate` of the gateway](#gateway). Use another certificate than the gateway |
| `administration.roles` | Windows only: accounts or groups that have each role, `reader`, `operator` or `administrator` |
| `administration.clients` | Programs that connect with a certificate: a list of `name`, `fingerprint` (`sha-256:` and the fingerprint) and `roles` |

- **Readers** see everything, audit log included. **Operators** also act on devices. **Administrators** manage profiles. They cannot act on devices: give both roles to a person who needs both.
- Windows accounts connect with Kerberos. NTLM is refused, because another server could relay it. Kerberos needs the name of the server to be registered for the account of the control program, see the [installation guide](../installation/README.md#administration-api).
- A client certificate is recognized by its fingerprint, whoever issued it, until it expires. Change the setting when the certificate is replaced. If there is at least one client, a browser may ask its user to choose a certificate: any choice, or none, still allows Kerberos.
- In the web interface, a person can also type the name and the password of a Windows account. AegisEST uses them once, to ask the domain for a Kerberos ticket for itself, and does not keep them. The same registered name is necessary.
- A session of the web interface ends after 30 minutes without use, after 8 hours, or at a restart. After 4 failed sign-ins, an account must wait 15 minutes. A computer must wait after 20.
- One address can have 50 connections at the same time, out of 200 in all.
- A change of role in this file needs a restart. A change in a Windows group takes effect at the next sign-in, or at the next Kerberos ticket for a program.

### Syslog

The control program sends each event of the [audit log](../security/README.md#audit-log) to a syslog server within seconds, over TLS 1.2 or 1.3 (RFC 5424 and 5425). There is no transport without TLS.

| Setting | Meaning |
|---|---|
| `syslog.server` | Name or address of the server, as in its certificate. Add the port if it is not 6514 |
| `syslog.authorityFile` | PEM file of the authorities to accept for this server. Without it, the authorities that the system trusts are accepted. The revocation of its certificate is not checked |
| `syslog.fingerprint` | Instead of an authority: `sha-256:` or `sha-1:`, then the fingerprint of the only certificate to accept. Its name and dates are then ignored. Change this setting when the certificate is replaced |
| `syslog.certificate` | Optional: certificate of AegisEST, with the same settings as [`certificate` of the gateway](#gateway). Many servers require one. The account of the control program must be able to read its private key |

- The server must frame messages by their length ("octet counting"), and close the TLS connection when AegisEST does, as the standard requires. This is how AegisEST knows that the events arrived.
- If the server cannot be reached, the events stay in the database and are sent when it is back. An error is written to the log at the first failure, then every hour.
- After a cut, the server may receive some events twice. The `sequence` number shows it.
- A new server receives the whole log from the first event that the database still holds.

### Retention of the audit log

`auditRetentionDays` is a number of days from 30 to 36500, such as `365`. Each event is kept at least that long, and removed about a week later at most: see [remove the old events](../administration/README.md#remove-the-old-events). A removal is final.

- Without this setting, nothing is removed.
- If a syslog server is configured, an event stays until that server has received it, even if that takes longer.
- The age is computed with the clock of the server. Keep it synchronized: a clock set years ahead would make every event look old.

## CRL publisher

This small program is optional. It runs on the server of the authority, and reads `publisher.json`.

| Setting | Meaning |
|---|---|
| `authority.adcs` | AD CS authority, written as for the gateway |
| `logs` | Optional: files of the technical log, see [above](#folders-and-partitions) |

Every 30 seconds, it compares the last CRL of the authority with the certificates revoked since. If one is missing, it asks for a new complete CRL, which the authority writes to its usual publication locations. Without the publisher, a revocation reaches the CRL at the next scheduled publication.

Its account needs the right *Manage CA*, because AD CS has no lesser right to publish a CRL. This right also allows the settings and rights of the authority to be changed: use an account of its own, only on the server of the authority. The program opens no port and does not communicate with AegisEST.

It does not publish delta CRLs, and does not check that the copy to each location succeeded. AegisEST reads the CRL where devices find it, so a ban stays "not seen in a CRL yet" if a copy fails.

## Gateway

| Setting | Meaning |
|---|---|
| `listen` | IP address and port, such as `192.0.2.1:443` or `[::]:443` |
| `authority.adcs` | AD CS authority, written `server\\name` in JSON: the computer, then the common name of the authority. `certutil -dump` shows both. The template comes from the `authorityProfile` of each profile |
| `certificate.thumbprint` | Windows: thumbprint of a certificate in the Personal store of the computer. The gateway's account must be able to read its private key |
| `certificate.certificateFile`, `certificate.keyFile` | Instead of the thumbprint: two PEM files. The first holds the certificate, followed by its intermediates. The second holds the private key, without a password |
| `logs` | Optional: files of the technical log, see [above](#folders-and-partitions) |
| `channel.address` | Same value as for the control program |
| `channel.peerAccount` | Windows only: account of the control program. The gateway refuses a pipe that belongs to another account |

The gateway only runs on Windows, because AD CS cannot be reached from another system. It sends requests under its own account, which needs the right to enroll with the templates and to request certificates from the authority, and nothing more. The gateway does not check yet that its account has no other right.

If the authority does not answer, devices get HTTP 503 and the log gives the Windows error code. If the connection is lost during a submission, the result is unknown: the request is not sent again, and the control program looks for it in the records of the authority. Each request carries the attribute `AegisEstEnrollment`, with the identifier of the enrollment.

A certificate is read when the program starts: restart the gateway after replacing it.

One address can have 50 connections at the same time, out of 500 in all. The next ones are closed before the handshake, and nothing is written to the log. This also counts devices that share one address, behind a router that translates addresses.

Outside Windows, the socket is open to the owner and group of the control program only. Put it in a folder that has the same limits.

## Profiles and devices

They are stored in the database. Until the web interface exists, they come from a [file to import](../administration/README.md#import-profiles-and-devices).
