# EST conformance matrix

> The tests now run most of these requirements against a real HTTPS listener with a lab authority. The final program, its configuration and AD CS are not covered yet. A requirement will be reported as met only when its automated test passes against the service. The matrix covers the server side and the operations of the first release.

This matrix summarizes the requirements in our own words. The RFC text prevails. Before phase 2 is closed, it must be reviewed line by line against the full text, including its errata.

Levels follow [RFC 2119](https://www.rfc-editor.org/info/rfc2119). "Policy" marks an AegisEST choice that the RFC allows but does not require.

## Transport and HTTP

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| T-01 | EST runs over HTTPS | 7030 §3.3 | MUST | No plain HTTP listener |
| T-02 | TLS 1.0 and 1.1 are never negotiated | 8996 §4, §5 | MUST NOT | TLS 1.2 and 1.3 only |
| T-03 | The server is authenticated during the handshake | 7030 §3.3 | MUST | Server certificate; no anonymous or NULL suite |
| T-04 | The server certificate follows the RFC 5280 profile | 7030 §3.3.1 | MUST | Checked at startup |
| T-05 | Certificate-based client authentication is supported | 7030 §3.3.2 | MUST | Certificate requested in the handshake |
| T-06 | TLS session resumption is supported | 7030 §3.3 | SHOULD | Enabled; authorization is checked again for each request |
| T-07 | Secure renegotiation is used when renegotiating | 7030 §3.5 | MUST | Renegotiation is disabled |
| T-08 | The `/.well-known/est` path is supported | 7030 §3.2.2 | MUST | Fixed base path |
| T-09 | The service works with and without a label | 7030 §3.2.2 | MUST | Default label |
| T-10 | A label is not the name of an operation | 7030 §3.2.2 | MUST NOT | Refused in the configuration |
| T-11 | HTTP Basic is used only over TLS | 7030 §3.2.3, 8996 | MUST | Only offered on the EST listener |
| T-12 | The server does not assume that clients support HTTP authentication | 7030 §3.2.3 | MUST NOT | Certificate authentication always available for renewal |
| T-13 | `Content-Transfer-Encoding` is ignored | 8951 §3 | MUST | Header never read |
| T-14 | Base64 with or without line breaks and spaces is accepted | 8951 §3.1 | SHOULD | Tolerant decoder, strict DER parser afterwards |

## CA certificates

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| C-01 | `/cacerts` is supported | 7030 §4.1.2 | MUST | First release |
| C-02 | No client authentication is required | 7030 §4.1.2 | SHOULD NOT | Open |
| C-03 | Success is 200 with a certs-only response | 7030 §4.1.3 | MUST | `application/pkcs7-mime` |
| C-04 | The current root certificate is included | 7030 §4.1.3 | MUST | Read from the authority |
| C-05 | Intermediate certificates needed for the chain are included | 7030 §4.1.3 | MUST | Read from the authority |
| C-06 | The three root rollover certificates are included | 7030 §4.1.3 | SHOULD | Included when the authority provides them |

## Enrollment and renewal

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| E-01 | `/simpleenroll` and `/simplereenroll` are supported | 7030 §4.2 | MUST | First release |
| E-02 | The client is authenticated | 7030 §4.2 | MUST | Code or certificate |
| E-03 | The client's authorization is checked | 7030 §3.7, §4.2 | MUST | Inventory and device state |
| E-04 | The request is a PKCS #10 request | 7030 §4.2.1 | MUST | `application/pkcs10`, signature verified |
| E-05 | On renewal, the subject and SAN are identical to those of the certificate | 7030 §4.2.2 | MUST | Compared by value |
| E-06 | On renewal, `ChangeSubjectName` may be present | 7030 §4.2.2 | MAY | **Policy:** refused |
| E-07 | The same key means renewal, a new key means rekey | 7030 §4.2.2 | Definition | **Policy:** same key refused by default, profile option |
| E-08 | Success is 200 with a certs-only response | 7030 §4.2.3 | MUST | Contains only the issued certificate |
| E-09 | A problem returns a suitable 4xx or 5xx status | 7030 §4.2.3 | MUST | [Status table](est-flows.md#errors) |
| E-10 | An error without a content type is readable plain text | 7030 §4.2.3, 8951 §5 | MUST | Short text, `text/plain` |
| E-11 | A 202 response includes `Retry-After` | 7030 §4.2.3 | MUST | [Deferred issuance](est-flows.md#deferred-issuance) |
| E-12 | A request may wait for manual approval | 7030 §4.2 | MAY | Profile option |
| E-13 | The client may close the connection and repeat its request | 7030 §4.2.3 | Behavior | Request recognized by its public key |

## Proof of possession and channel binding

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| P-01 | A channel binding value sent by the client is verified | 7030 §3.5, §4.2 | MUST | Verified over TLS 1.2; refused over TLS 1.3, where it cannot be |
| P-02 | A request without the value may be refused | 7030 §3.5 | MAY | Profile option |
| P-03 | If the value is required, `/csrattrs` announces `challengePassword` | 7030 §4.5.2, 8951 §4 | MUST | Derived from the same option |
| P-04 | A refusal for this reason is explained in text | 7030 §3.5 | SHOULD | Specific message |
| P-05 | `tls-unique` is not used over TLS 1.3 | 9266 §3 | Definition | See P-01 |

## Request attributes

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| A-01 | `/csrattrs` requires no client authentication | 7030 §4.5 | SHOULD NOT | Open; contains no device data |
| A-02 | Success is 200 with `application/csrattrs` | 7030 §4.5.2, 8951 §4 | MUST | Generated from the profile |
| A-03 | 204 or 404 means that no attributes are available | 7030 §4.5.2 | Definition | 404 |
| A-04 | A required cryptographic system is announced | 7030 §4.5.2, 8951 §4 | MUST | EC key, P-384 curve, accepted signature |
| A-05 | At most one extension request attribute, with exactly one value | 9908 §3.2 | MUST | Enforced by the encoder |
| A-06 | A request template follows the version and uniqueness rules | 9908 §3.4 | MUST | Template available as a profile option |
| A-07 | The older attribute list may still be served | 9908 §4 | MAY | Default, for older clients |

## Optional operations

| ID | Requirement | Source | Level | Design |
|---|---|---|---|---|
| O-01 | `/fullcmc` | 7030 §4.3 | OPTIONAL | 501, which clients read as "not implemented" |
| O-02 | `/serverkeygen` | 7030 §4.4 | OPTIONAL | 501. The private key stays on the device |
| O-03 | Authentication without any certificate (such as TLS-SRP) | 7030 §3.3.3 | OPTIONAL | Not provided |

## Stricter than the standard

These refusals are choices. They must appear in the user documentation, so that nobody mistakes them for RFC requirements.

| Choice | Can a profile change it? |
|---|---|
| Same key refused on renewal | Yes, with a maximum age |
| Algorithms other than ECDSA P-384 refused | Yes |
| `ChangeSubjectName` refused | No |
| Expired certificate refused | No; a new enrollment is needed |
| Renewal refused when the CRL has expired | No |

## Tests

- Each ID becomes the name of at least one automated test in `tests/Protocol`, run over TLS 1.2 and TLS 1.3 where relevant. The build fails if an ID has no test.
- Protocol tests use the lab authority adapter, and run on Windows and Linux.
- An independent EST client is used in addition to our own test client, so that the same mistake is not made on both sides.
- Device tests complete these tests and never replace them. A device that departs from the standard is recorded in the [interoperability](../interoperability/README.md) results; the matrix does not change.
