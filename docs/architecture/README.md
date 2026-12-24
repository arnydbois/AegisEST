# Architecture

> Design proposal, not yet validated. The module breakdown and technologies may change after the interoperability tests.

## Overview

```mermaid
flowchart LR
    E[Devices] -->|EST over HTTPS| G[AegisEST]
    O[Operators] -->|Web interface| A[Administration API]
    X[External tools] --> A
    A --> G
    G --> B[(Database)]
    G -->|AD CS adapter| C[Certification authority]
    C -->|Certificates| G
    C -->|Publishes| L[CRL]
    G -->|Retrieves and verifies| L
```

The authority signs, revokes and publishes CRLs. AegisEST authenticates the device, checks the request, forwards it and tracks the certificate.

## Modules

| Module | Responsibility |
|---|---|
| `AegisEST.Protocol` | EST protocol (RFC 7030) |
| `AegisEST.Security` | Authentication and security checks |
| `AegisEST.Enrollment` | Enrollment and renewal |
| `AegisEST.CA` | Generic interface to authorities |
| `AegisEST.CA.ADCS` | Microsoft AD CS adapter |
| `AegisEST.Inventory` | Devices and authorized identities |
| `AegisEST.Lifecycle` | Device and certificate states |
| `AegisEST.Revocation` | Revocation, CRL publication and verification |
| `AegisEST.Audit` | Logging and audit |
| `AegisEST.API` | Versioned administration API |
| `AegisEST.Web` | Graphical interface |
| `AegisEST.Service` | Hosting and execution |
| `AegisEST.CLI` | Command-line administration |

Three rules govern the dependencies between modules:

- only `AegisEST.CA.ADCS` may depend on AD CS and its Windows interfaces;
- `AegisEST.Web` goes through the API and never accesses the authority directly;
- authorization checks are enforced on the server, never in the interface alone.

## EST operations

| Operation | Plan |
|---|---|
| `/cacerts` | First release |
| `/simpleenroll` | First release |
| `/simplereenroll` | First release |
| `/csrattrs` | First release |
| `/serverkeygen` | Not a priority: the private key must stay on the device |
| `/fullcmc` | Not a priority |

## Renewal

Before forwarding a request, AegisEST must check:

1. the certificate presented, its validity and its revocation status;
2. the device it belongs to and that device's state;
3. the subject and SANs, which cannot change during renewal;
4. the key, which must be new;
5. the algorithm, curve and certificate profile.

The authority must check the request as well: the checks made by AegisEST do not replace its own.

Renewal is **autonomous** when the device triggers it, or **orchestrated** when an external tool triggers it on the device. AegisEST handles the request in the same way in both cases and does not include any vendor-specific driver.

## Certificate profiles

Two separate profiles are planned, because their uses and checks differ:

- **Web**: the device's HTTPS administration interface;
- **802.1X**: authentication of the device on the network.

## Initial cryptographic policy

- ECDSA on the P-384 curve (`secp384r1`), with SHA-384.
- A new key for each renewal.
- A proposed validity of two years, with renewal after two thirds of that period.

This policy must remain configurable and must not be hard-coded in the protocol.

## Persistent operations

Revoking a certificate or banning a device involves several steps, some of which depend on the authority. Each operation must be recorded, be able to resume after an interruption, and never be reported as complete while a critical step has failed.

## Proposed technologies

- C#, .NET 10 and ASP.NET Core.
- Windows Server as the first target, for integration with AD CS.
- Protocol, generic checks, API and web interface with no dependency on Windows.
- Database: to be chosen.
