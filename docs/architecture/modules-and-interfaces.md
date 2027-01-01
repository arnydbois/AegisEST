# Modules and interfaces

> Validated design. The interfaces below are design contracts, not product code. Names may change during development.

## Processes

| Process | Runs on | Technical identity | Right on AD CS | Reachable from |
|---|---|---|---|---|
| `AegisEST.Gateway` | AegisEST server | Request | Enroll, on the device templates only | Device networks |
| `AegisEST.Service` (control) | AegisEST server | Revocation | Issue and Manage Certificates | Administration network |
| `AegisEST.CrlPublisher` | Authority server | Publication | Manage CA | Nothing: it only makes outgoing calls |

With AD CS, each identity is a separate group managed service account (gMSA).

The gateway and the control process communicate through a local named pipe, using gRPC. The pipe's access list admits only the gateway's account, and the pipe exposes only the operations in [`IEnrollmentDecisions`](#gateway-to-control-process). If the control process does not answer, the gateway returns HTTP 503 and issues nothing.

## Modules

| Module | Responsibility | Used by | Windows only |
|---|---|---|---|
| `AegisEST.Protocol` | EST messages, encodings, status codes | Gateway | No |
| `AegisEST.Security` | Request parsing, chain and policy checks, channel binding | Gateway, control | No |
| `AegisEST.Enrollment` | Enrollment and renewal decisions, codes, deferred requests | Control; the gateway only uses its interface | No |
| `AegisEST.CA` | Authority interfaces and their data types | All | No |
| `AegisEST.CA.ADCS` | AD CS adapter | All, each with its own part | **Yes** |
| `AegisEST.Inventory` | Devices, authorized identities, profiles | Control | No |
| `AegisEST.Lifecycle` | Device states and persistent operations | Control | No |
| `AegisEST.Revocation` | Revocation, CRL publication requests and verification | Control | No |
| `AegisEST.Audit` | Audit events, their chain, their export and syslog | Control | No |
| `AegisEST.API` | Versioned administration API | Control | No |
| `AegisEST.Web` | Web interface, static files that call the API | Browser | No |
| `AegisEST.CLI` | Command-line client of the API, plus local setup and recovery commands | Administrator | No |
| `AegisEST.Service` | Control process host | - | No |

Six modules are added to the initial breakdown.

| New module | Why |
|---|---|
| `AegisEST.Gateway` | Host for the process exposed to devices |
| `AegisEST.CrlPublisher` | Host for the publisher on the authority server |
| `AegisEST.Installation` | Work of the installation assistants: checks, configuration files, rights, services, firewall |
| `AegisEST.Setup` | Windows of the assistants of both roles |
| `AegisEST.Channel` | Pipe or socket between the gateway and the control process, and reading of configuration files |
| `AegisEST.Storage` | Database access, kept out of the business modules |

### Dependency rules

- Only `AegisEST.CA.ADCS` may depend on AD CS and its Windows interfaces. The hosts load it through `AegisEST.CA`.
- `AegisEST.Protocol` depends on no other module, on no authority and on no database.
- `AegisEST.Gateway` must not reference `AegisEST.Storage`, `AegisEST.Revocation` or `AegisEST.API`.
- `AegisEST.Web` only calls the API.
- Automated architecture tests enforce these rules in the build.

## Gateway to control process

```csharp
// Implemented by the control process, called by the gateway over the local pipe.
public interface IEnrollmentDecisions
{
    // Checks identity, device state, code, profile and policy, then records the intent.
    // Nothing may be sent to the authority without an Approved decision.
    Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken ct);

    // Checks the issued certificate and the device state again.
    // The gateway delivers the certificate only on Release.
    Task<DeliveryDecision> CompleteAsync(
        EnrollmentId id, AuthorityOutcome outcome, CancellationToken ct);

    // CA certificates, request attributes and limits for an EST label.
    Task<EstLabelSettings> GetLabelAsync(string? label, CancellationToken ct);

    // Records refusals decided in the gateway, such as a malformed request.
    Task ReportRefusalAsync(RefusedAttempt attempt, CancellationToken ct);
}
```

`EnrollmentAttempt` carries the operation, label, request (DER), certificate presented, enrollment credentials if any, source address, TLS version and channel binding result. The credentials exist only in memory and must never appear in a log, trace or exception.

`EnrollmentDecision` is one of `Approved` (with the authority request number if the result must be retrieved rather than submitted), `Deferred` (with a delay), `AlreadyIssued` (with the certificate) or `Refused` (with an HTTP status and a reason that is safe to show to the client).

## Authority abstraction

The interfaces are split by **right required**, so that each process loads only what its identity is allowed to do.

```csharp
// Loaded by the gateway. Request identity.
public interface ICertificateIssuer
{
    Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken ct);
    Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken ct);
}

// Loaded by the control process. Read access.
public interface IAuthorityReader
{
    Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(DateTimeOffset since, CancellationToken ct);
    // Unexpired certificates. Null for all of them.
    Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(DateTimeOffset? since, CancellationToken ct);
    Task<AuthorityOutcome> ReadAsync(AuthorityRequestId id, CancellationToken ct);
}

// Loaded by the control process. Revocation identity.
public interface ICertificateRevoker
{
    // Null once the authority has confirmed, otherwise the reason of the failure.
    Task<string?> RevokeAsync(byte[] certificate, CancellationToken ct);
}

// Loaded by the publisher only. Publication identity.
public interface ICrlPublisher
{
    Task<byte[]> ReadCrlAsync(CancellationToken ct);
    Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken ct);
    Task PublishAsync(CancellationToken ct);
}
```

| Type | Content |
|---|---|
| `IssuanceRequest` | Request (DER, unchanged), authority profile name, correlation identifier |
| `AuthorityOutcome` | `Issued` (certificate, request number), `Pending` (request number), `Denied` (reason) or `Unavailable` (with whether the request may have been received) |
| `AuthorityRecord` | Request number, state, requester, enrollment identifier, template, serial number, common name, end of validity |

Rules that apply to any adapter:

- `Unavailable` never means `Denied`. The outcome of a submission that timed out is unknown, and is settled by reading the authority's records.
- `RevokeAsync` is idempotent: revoking an already revoked certificate succeeds.
- The adapter returns the authority's own message to the operator, never to the device.
- The reason sent to the authority is always `unspecified`; the reason given by the operator stays in AegisEST. `certificateHold` is excluded because it is reversible, whereas a revoked certificate must never be restored.

A second adapter, a disposable lab authority, serves the automated tests. It verifies that the abstraction does not hide AD CS assumptions, and lets protocol tests run on any system. The [test server](../../tests/TestServer/README.md) also uses it, so that other projects can test an EST client against AegisEST. It is never shipped in a release.

## AD CS adapter

| Interface | AD CS call | Right |
|---|---|---|
| `SubmitAsync` | `ICertRequest3::Submit`, PKCS #10 in base64 without any other change, `CertificateTemplate` attribute | Enroll |
| `RetrieveAsync` | `ICertRequest3::RetrievePending`, `GetCertificate` | Enroll |
| `ReadSinceAsync` | `ICertView2`, restricted by request number | Read |
| `RevokeAsync` | `ICertAdmin::RevokeCertificate` | Officer |
| `ReadCrlAsync` | `ICertAdmin::GetCRL` | Read |
| `ListRevokedAsync` | `ICertView`, restricted to revoked and unexpired certificates | Read |
| `PublishAsync` | `ICertAdmin2::PublishCRLs`, complete CRL only | Administrator |

The rights come from [MS-CSRA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538). "Officer" is shown in the console as *Issue and Manage Certificates*, and "Administrator" as *Manage CA*. Enroll and Officer both imply Read.

Points to respect:

- **Officer does more than revoke.** It also allows pending requests to be approved. The adapter does not expose that ability, but the Windows right includes it. AD CS can limit officers (`SetOfficerRights`); whether it can limit this account to the device templates must be tested in a lab.
- **Encrypted calls.** Administration calls use RPC packet privacy, which AD CS can require.
- **Subject alternative names** travel only in the signed request, never as an AD CS request attribute. The authority must not enable `EDITF_ATTRIBUTESUBJECTALTNAME2`.
- **Signature hash.** AD CS signs with the hash configured for the whole authority, not per template. The adapter cannot ask for SHA-384: the control process checks the issued certificate, and a mismatch raises an alert.
- **Delta CRLs.** The publisher only asks for complete CRLs, because asking for a delta CRL fails if the authority has not enabled them. The control process reads the delta CRLs that the authority publishes by itself, if their addresses are configured.
- **Correlation.** The adapter adds the enrollment identifier as a request attribute, so that a submission interrupted by a failure can be found again. A standalone authority keeps this attribute. This remains to be confirmed on an enterprise authority; if it does not keep it, the public key is used instead.

### Second check by the authority

The request identity can submit any request to the device templates, whatever AegisEST decided. The authority must therefore apply its own policy: allowed names, key type and curve. [TameMyCerts](https://github.com/Sleepw4lker/TameMyCerts), a policy module under the Apache 2.0 license, is the planned way to do so. AegisEST does not embed it, and its rules are installed by the authority's administrator.

### Certificate templates

| | Web | 802.1X |
|---|---|---|
| Purpose | HTTPS administration of the device | Network authentication of the device |
| Key | ECDSA P-384 | ECDSA P-384 |
| Extended key usage | Server authentication, client authentication | Client authentication |
| Link to an Active Directory account | **None** | Required: SID extension |
| Subject and SAN | From the request, checked twice | From the request, checked twice |

- **Client authentication in the Web profile** lets the certificate authenticate its own renewal over TLS. Because it carries no SID, it must not be accepted for 802.1X. The lab must confirm this.
- **The SID goes in the certificate extension, not in the SAN.** Microsoft supports both forms, but RFC 7030 requires the SAN of a renewal request to be identical to that of the current certificate. A SID added to the SAN by the authority would be missing from the device's next request, and the renewal would be refused. TameMyCerts documents adding the extension.
