# Security

> Rules targeted by the design. Only the enrollment and renewal rules are implemented, in a library without a service. The [security model](../architecture/security-model.md) details how they would be applied.

To report a vulnerability, see the [security policy](../../SECURITY.md).

## Privilege separation

AegisEST has neither access to the authority's private key nor general administration rights over it. Three separate technical identities are planned:

| Identity | Only right granted |
|---|---|
| Request | Submit a request and retrieve the certificate |
| Revocation | Revoke a certificate |
| Publication | Trigger CRL publication |

Compromising the service exposed to devices must therefore not be enough to revoke certificates or publish a CRL. With AD CS, the use of group managed service accounts (gMSA) is being considered. The feasibility of this separation is still to be proven in a lab.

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

| Role | Planned rights |
|---|---|
| Reader | Read-only access |
| PKI operator | Devices, enrollments, revocations and bans |
| Administrator | Accounts, roles, policies and authorities |

It must be possible to require approval by a second operator for sensitive actions. Administering AegisEST does not grant any administration rights over AD CS.

## Audit log

Requests, refusals, revocations, state changes and configuration changes are recorded with their author, UTC date and result. Private keys, enrollment codes and secrets are never logged. Syslog export over TLS is planned.

## Emergency stop

A global stop of certificate issuance is planned. Revocation and banning must remain possible during that stop.
