# Security

> Rules that AegisEST applies. What is designed but does not exist yet is marked "Not yet", and listed in the [security model](../architecture/security-model.md#not-yet).

To report a vulnerability, see the [security policy](../../SECURITY.md).

## Privilege separation

AegisEST has neither access to the authority's private key nor general administration rights over it. Three separate technical identities are used:

| Identity | Only right granted |
|---|---|
| Request | Submit a request and retrieve the certificate |
| Revocation | Revoke a certificate |
| Publication | Trigger CRL publication |

Compromising the service exposed to devices must therefore not be enough to revoke certificates or publish a CRL. With AD CS, each one is a group managed service account (gMSA). A full installation of this kind was tried in a lab. The refusals when a right is missing have not been tried yet.

Creating certificate templates and granting rights belong to a separate installation procedure, carried out by an administrator of the authority.

## Initial enrollment

It is closed by default. An operator opens it for a specific device with a code that is:

- random and single-use;
- valid for 24 hours by default;
- bound to the device identifier;
- transmitted only over TLS;
- stored as a hash and never written to the logs.

An expired certificate must follow a specific procedure that does not freely open initial enrollment.

## Device states

| State | EST requests | Existing certificates |
|---|---|---|
| Authorized | Accepted according to policy | Kept |
| Disabled | Refused | Kept, with no automatic revocation |
| Banned | Refused immediately | All unexpired certificates are to be revoked |

Reinstating a banned device returns it to the authorized state. It must enroll again, and its revoked certificates are never restored.

## Banning a device

1. The operator gives a reason and confirms.
2. AegisEST blocks the device immediately, even if the authority is unavailable.
3. AegisEST finds all unexpired certificates of the device, **including those issued outside EST**.
4. The authority revokes them, then publishes the CRL.
5. AegisEST verifies the CRL's signature, its validity and the presence of the expected serial numbers.

A failed step remains visible and can be resumed. The local block stays in place in the meantime.

A published CRL is not necessarily taken into account everywhere at once, because the systems that use it may cache it. AegisEST must therefore never report a revocation as effective across the whole network just because the CRL has been published.

## Roles

| Role | Rights |
|---|---|
| Reader | Read-only access, audit log included |
| PKI operator | Devices, enrollments, revocations and bans |
| Administrator | Profiles, and therefore templates, accepted authorities and key rules. CRL addresses, syslog server and retention of the audit log |

The [administration API](../api/README.md) checks them for each request, also for the web interface, which only hides what the person cannot do. The `aegisest` command does not: it has the rights of the account that runs it on the files of the server.

**An operator chooses the names of the devices, so also those of the certificates.** Without a limit, one of them could be the name of another server. An administrator limits them in each profile with its [accepted domains](../administration/README.md#import-profiles-and-devices): use a domain that only holds devices. The limit is checked when a name is saved and at each request. It does not cover IP addresses, nor a common name without a dot.

Not yet: approval by a second operator for sensitive actions. Administering AegisEST does not grant any administration rights over AD CS.

## Audit log

Requests, refusals, revocations, state changes and configuration changes are recorded with their author, UTC date and result. Private keys, enrollment codes and secrets are never logged.

- An event is written in the same transaction as the change. If the log cannot be written, the change does not happen and no request goes to the authority.
- The author is the account that ran the command, the device, or the service. A client that failed to authenticate has no name as an author. The device column then only shows which device it claimed to be, or which one owns the certificate presented.
- The name sent by a client is not recorded if no device has it: it may be a code typed in the wrong field.
- Each wrong code is recorded, up to the [attempt limits](../architecture/est-flows.md#attempt-limits). Any other refusal is recorded once in 10 minutes for the same address, reason and device. A first request without credentials is normal and is not recorded.
- An administrator can change the syslog server and shorten the retention from the web interface. Each change is recorded, and sent within seconds to the server in use, so usually before the restart that applies it. Watch for `SettingsChanged` there: a stolen administrator account could use it to send the log elsewhere or to remove old events.
- What the gateway refuses by itself, such as a request that is too large, is not in this log.

The database refuses to change an event. It only accepts the removal of the oldest ones, at the end of the [retention period](../administration/README.md#remove-the-old-events), once that removal is recorded in the log. Each event also holds the hash of the previous one, so `aegisest audit-check` finds a change made by bypassing the database. This does not stop someone who controls the server from writing the whole log again. Only a copy kept elsewhere reveals it.

### Copy on a syslog server

Each event can be sent to a [syslog server](../configuration/README.md#syslog), which should have other administrators than AegisEST.

- The text of the message is the same JSON object as in an export, so the server or an auditor can check the hashes. A missing `sequence` number means that events were lost or removed. The syslog server applies its own retention period: AegisEST never removes anything there.
- The facility is 13, "log audit". The severity is 6 for a success, 4 for a refusal, 3 for a failure, and 1 (alert) for a certificate that AegisEST never approved. The message type is the action, such as `DeviceBanned`.
- If the last event sent is no longer the same in the database, AegisEST writes the critical error 133 to its log and sends the whole log again, so that the server holds both versions. Someone who controls the server can avoid this: compare the copy with the database from time to time.
- The events still waiting when an attacker takes control of the server can be changed before they are sent.

### Format of the hash

To check an exported log with another program, join the 14 values below, then compute the SHA-256 hash of the UTF-8 text, in upper case hexadecimal. Each value is written as its length in bytes, `:`, the value and `,`. An absent value is written `-,`.

`aegisest-audit-1`, `sequence`, `previousHash`, `at`, `authorKind`, `authorName`, `action`, `result`, `source`, `device`, `profile`, `serialNumber`, `operationId`, `detail`.

The first event has 64 zeros as its `previousHash`. If the log begins later, its first event must follow a recorded removal: an `AuditLogShortened` event by the service, whose `detail` is `Events up to <sequence> removed. Last hash: <hash>`, with the previous number and the `previousHash` of that first event.

## Emergency stop

An operator or an administrator can [stop the issuance](../administration/README.md#stop-the-issuance) for every device. Revocation and banning remain possible during that stop. Only an administrator can resume. After a restore, the issuance stops by itself until the records of the authority were read and an administrator resumes it. AegisEST recognizes the backups that it made. After another kind of copy, such as the restore of a virtual machine, [a command](../administration/README.md#restore-a-backup) must be run. Not yet: an automatic stop when the CRL has expired. Renewals are already refused without a valid CRL.
