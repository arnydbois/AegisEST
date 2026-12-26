# Technology choices

> Validated design. The sources were consulted on December 24, 2026. "To be proven" means that no test has confirmed the point.

## Summary

| Subject | Choice | Reason | Rejected |
|---|---|---|---|
| Language and runtime | C#, .NET 10 | Good access to AD CS and Windows accounts, one language for the whole product, support until November 14, 2028 | Go: EST libraries exist, but AD CS interfaces are impractical. .NET 11: support ends on the same day |
| HTTP server | Kestrel | Runs on every system, exposes the TLS connection | HTTP.sys and IIS: Windows only |
| Process communication | gRPC over a named pipe | Strict contract, Windows access control, no network port | Local HTTP port: reachable by any local account. Shared database: would let the gateway lift a ban |
| Database | SQLite through EF Core | One file, simple offline installation and backup, small volume | PostgreSQL, SQL Server: one more server to operate. Possible later through `AegisEST.Storage` |
| Web interface | Blazor WebAssembly, static files | Same language, no server privilege, necessarily uses the API | Server-side Blazor: tempting to bypass the API. JavaScript framework: second toolchain |
| Interface languages | French and English, from .NET resource files | Texts stay out of the code. The API returns stable codes, which the interface translates | Texts written in the pages or returned by the API |
| API description | OpenAPI, generated during the build | Documentation cannot drift from the code | Handwritten file |
| CRL publisher | Signed Windows service | Single task, testable, no script | PowerShell script or scheduled task: may be blocked by endpoint protection |
| Installation | Signed installer and `AegisEST.CLI` | Works offline, no script to run | Installation scripts |

Outside Windows, the named pipe is replaced by a Unix domain socket with file permissions.

## Kestrel and client certificates

- The `AllowCertificate` mode asks for a client certificate and accepts its absence. The certificate check is replaced by our own, which classifies the certificate instead of closing the connection ([Kestrel source](https://github.com/dotnet/aspnetcore/blob/release/10.0/src/Servers/Kestrel/Core/src/Middleware/HttpsConnectionMiddleware.cs)).
- **This mode has a danger:** once the handshake accepts any certificate, its mere presence proves nothing. Only `AegisEST.Security` may read it, and it returns either a validated identity or a refusal reason. An architecture test forbids any other access.
- Asking for the certificate later, only on some paths, was rejected: it depends on renegotiation in TLS 1.2 and is not available over HTTP/2.
- Chains are built with an explicit list of accepted authorities, not with the machine's trust store.

## Channel binding

- Kestrel exposes the connection's `SslStream` through [`ISslStreamFeature`](https://github.com/dotnet/aspnetcore/blob/release/10.0/src/Servers/Kestrel/Core/src/Features/ISslStreamFeature.cs). `TransportContext.GetChannelBinding` returns the `tls-unique` value.
- The value's framing differs between Windows and OpenSSL, and session resumption changes which message it is based on. Tests on both systems, with and without resumption, are **to be proven**.
- .NET 10 has no public method to export TLS keying material, so `tls-exporter` cannot be computed for TLS 1.3. The development branch of .NET does not show one either. Windows offers the function ([Schannel](https://learn.microsoft.com/en-us/windows/win32/secauthn/querycontextattributes--schannel)), but .NET does not expose the necessary handle.
- This does not make the service non-conformant: no RFC defines `tls-exporter` for EST over HTTPS.

## Certificate requests and CRLs

- `CertificateRequest.LoadSigningRequest` reads a PKCS #10 request and verifies its signature. It also accepts SHA-1 and does not return the algorithm used, so AegisEST reads that field itself with the platform's ASN.1 reader.
- The request is sent to the authority without any change. Changing it would break its signature.
- .NET has no public method to verify a CRL signature or list its entries. AegisEST reads the CRL with the platform's ASN.1 reader and verifies the signature with the platform's cryptography. The automated tests use CRLs built by .NET, and results were compared by hand with OpenSSL.

## AD CS

| Point | Finding | Source |
|---|---|---|
| Publishing a CRL | Requires Administrator | [MS-CSRA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538) |
| Revoking | Requires Officer | Same |
| Reading the records | Read, Officer or Administrator | Same |
| `certificateHold` | Can be cancelled | [RevokeCertificate](https://learn.microsoft.com/en-us/windows/win32/api/certadm/nf-certadm-icertadmin-revokecertificate) |
| Delta CRL not enabled | Publication returns an error | [PublishCRLs](https://learn.microsoft.com/en-us/windows/win32/api/certadm/nf-certadm-icertadmin2-publishcrls) |
| Certificate to account mapping | Strong mapping enforced since 2025 | [KB5014754](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16) |
| Second policy check | TameMyCerts 1.8 runs on .NET 10 and can add the SID extension | [TameMyCerts](https://github.com/Sleepw4lker/TameMyCerts) |

The AD CS interfaces are COM components. The adapter therefore targets Windows, while every other library targets plain .NET. Requests only need a component included in Windows. Whether the administration component must be installed separately on the AegisEST server is to be checked in the lab.

## Installation and operation

- Binaries are self-contained, signed and delivered with their hashes and software bill of materials. No download happens on the server.
- **Neither installation nor operation requires a script.** Endpoint protection may block scripts and unknown programs. The installation guide will list the signed files to allow beforehand.
- Creating the accounts, templates and rights is a separate, documented procedure for the directory and authority administrators, using their usual tools.
- Configuration is one documented file for each process, without secrets. Everything else is stored in the database and managed through the API.

## Availability

A single instance is proposed. A short outage delays renewals but does not invalidate any certificate, because devices renew well before expiry. While AegisEST is down, it issues nothing, so a ban remains effective. The recovery procedure relies on backups, and its duration will be measured in phase 6.

## Dependencies

| Dependency | License | Use |
|---|---|---|
| ASP.NET Core, EF Core | MIT | Service, API, database access |
| SQLite | Public domain | Database |
| gRPC for .NET | Apache 2.0 | Process communication |

Each dependency will be verified, with its exact version, and added to [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) when it is introduced.

## To be proven in a lab

These points come from documentation or experience. They must be tested with a lab AD CS authority at the start of phase 2, before the rest of the adapter is built.

- [x] The gateway and control gMSAs work with only the rights listed in the [security model](security-model.md#technical-identities).
- [ ] The publication gMSA does too.
- [ ] The revocation right can be limited to the device templates.
- [x] AD CS keeps the correlation attribute sent with a request (standalone authority).
- [x] The authority signs with SHA-384, and starts validity slightly in the past (standalone authority, P-384 key).
- [ ] The SID extension is added and accepted for 802.1X with a P-384 certificate.
- [ ] A Web certificate is refused for 802.1X.
- [ ] An expired certificate may disappear from the CRL.
- [ ] `tls-unique` gives the same value as an independent client on Windows. This was verified on Linux with a Go client, with and without session resumption.
