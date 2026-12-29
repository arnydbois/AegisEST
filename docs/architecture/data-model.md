# Data model

> Validated design. Column types and names will be settled during development.

## Entities

```mermaid
erDiagram
    AUTHORITY ||--o{ PROFILE : offers
    PROFILE ||--o{ EST_LABEL : "selected by"
    DEVICE ||--o{ DEVICE_PROFILE : "allowed on"
    PROFILE ||--o{ DEVICE_PROFILE : ""
    DEVICE_PROFILE ||--o{ AUTHORIZED_NAME : "limited to"
    DEVICE_PROFILE ||--o{ ENROLLMENT_CODE : "opened by"
    DEVICE_PROFILE ||--o{ ENROLLMENT : requests
    ENROLLMENT_CODE |o--o| ENROLLMENT : authenticates
    ENROLLMENT |o--o| CERTIFICATE : produces
    AUTHORITY ||--o{ CERTIFICATE : signs
    DEVICE |o--o{ CERTIFICATE : owns
    DEVICE_KEY ||--o{ CERTIFICATE : "certified by"
    CERTIFICATE |o--o| CERTIFICATE : replaces
    DEVICE ||--o{ OPERATION : targets
    OPERATION ||--|{ OPERATION_STEP : contains
    AUTHORITY ||--o{ CRL : publishes
    OPERATION }o--o| CRL : "verified by"
```

| Entity | Main content |
|---|---|
| `Authority` | Adapter, connection, accepted chains, last record read, publication settings |
| `Profile` | Authority template, usage, algorithms and curves, request and certificate hashes, validity, key reuse rule, approval mode, channel binding rule |
| `EstLabel` | Path segment, profile, default flag |
| `Device` | Immutable identifier, name, vendor, model, allowed addresses, state, enrollment required flag, creator, date |
| `DeviceProfile` | Profiles the device may use, renewal switch, directory account for 802.1X |
| `AuthorizedName` | Exact subject, or one exact SAN value and its type. No wildcards |
| `EnrollmentCode` | Hash, expiry, state, reserved public key, creator. Never the code |
| `Enrollment` | Operation, request, public key hash, decision, authority request number, state, dates |
| `Certificate` | DER, serial number, thumbprint, subject, SAN, validity, public key hash, origin, link quality, state |
| `DeviceKey` | Public key hash, device, first certificate date |
| `Operation`, `OperationStep` | Type, author, reason, state, attempts, result of each step |
| `IssuanceStop` | Reason, author, date. Exists only during an emergency stop |
| `Setting` | Name, value changed from the web interface, in place of the one of the configuration file |
| `Crl` | Number, base or delta, dates, verification result |
| `AuditEvent` | See [audit log](security-model.md#audit-log) |
| `Approval` | Sensitive action, requester, second operator, result |

Operators, roles and API clients are also stored. Passwords are not: identities come from the directory.

**Device addresses** are an additional restriction, never a proof of identity.

## Device states

```mermaid
stateDiagram-v2
    [*] --> Authorized
    Authorized --> Disabled: disable
    Disabled --> Authorized: re-enable
    Authorized --> Banned: ban
    Disabled --> Banned: ban
    Banned --> Authorized: reinstate, enrollment required
```

There are three stored states. "Reinstated" is an action: it returns the device to `Authorized` with a flag that blocks renewals until a new enrollment succeeds.

A new device is authorized, but its initial enrollment is closed. It can obtain nothing until an operator opens enrollment.

## Certificate states

| State | Meaning |
|---|---|
| `Pending` | Requested, not yet issued |
| `Active` | Issued, unexpired, not revoked |
| `Replaced` | A newer certificate exists for the same profile. Still valid until it expires or is revoked |
| `Revoking` | Revocation requested. Already refused by AegisEST |
| `Revoked` | Confirmed by the authority |
| `Expired` | Computed from the dates, not stored |
| `Withheld` | Issued by the authority but not delivered to the device |

A replaced certificate is not revoked automatically: the device may not yet have installed the new one. A profile may ask for revocation after a delay.

## Origin and link of a certificate

| Origin | Link to the device |
|---|---|
| Issued through AegisEST | Certain |
| Found in the authority's records | Confirmed by an operator. The name in the certificate is only a suggestion |

The control process reads new records from the authority at regular intervals. This has two purposes: to know certificates issued outside EST, and to **detect a certificate issued with the request identity that AegisEST never approved**. The second case raises a security alert.

In place: the second case, and the certificates issued with a template of AegisEST for another account. AD CS writes a number instead of the name of most templates, so AegisEST learns it from the certificates that it knows. An operator can link both kinds to a device, from the web interface or the API:

- The control process asks the authority for the certificate itself, and compares its serial number. The operator only gives the name of the device.
- The certificate takes the state `Linked`, without a profile. A ban revokes it with the others. If the device is already banned, its revocation starts at once.
- It never authenticates a renewal, because it did not pass the checks of AegisEST. The device enrolls with a code to obtain a certificate that it can renew.
- Its key then belongs to the device, and its age counts from the start of the certificate. A certificate whose key belongs to another device is refused.

## Invariants

The database enforces these rules, in addition to the code. Rules 1, 3, 4, 5 and 7 are in place, with unique indexes and triggers. Rules 6 and 8 are in place in the code:

1. A serial number is unique for a given authority.
2. A certificate issued through AegisEST has exactly one enrollment and one device.
3. A public key belongs to one device only.
4. A code is linked to one device and one profile, and is consumed at most once.
5. Only one enrollment may be in progress for a device, profile and public key.
6. The device state and its audit event are written in the same transaction.
7. A revoked certificate never returns to another state.
8. Restoring a backup never lifts a ban silently: after a restore, issuance stays stopped until the authority's records have been read again and an administrator confirms. Each backup carries a mark (`user_version` of SQLite), which the first opening replaces with this stop.

## Retention and backup

- Certificates and enrollments are kept for as long as the device exists, then for a configurable period.
- Audit retention is configurable, and one year is proposed. Without this setting, no event is removed. A removal starts from the oldest event, waits for the syslog server, and is recorded so that the rest can still be checked.
- Backups use the database's online copy mechanism, without stopping the service. They contain no private key and no code.
- Updates apply versioned migrations after an automatic backup. A database already used by a newer version is refused.
- Each transaction is written to disk before it is confirmed, so that a power failure cannot lift a ban.
