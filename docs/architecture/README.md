# Architecture

> **Status: validated on December 24, 2026.** Two vendors have since renewed a P-384 certificate over EST ([results](../interoperability/README.md#results)), so development of the EST service has started.

## Documents

| Document | Content |
|---|---|
| This page | Principles, overview, decisions |
| [Modules and interfaces](modules-and-interfaces.md) | Modules, processes, authority abstraction, AD CS adapter |
| [EST flows](est-flows.md) | Enrollment, renewal, deferred issuance, banning, CRL publication |
| [Data model](data-model.md) | Entities, states, invariants |
| [Security model](security-model.md) | Trust boundaries, identities, threats, audit |
| [EST conformance matrix](est-conformance.md) | Each RFC requirement, the design that meets it and its planned test |
| [Technology choices](technology-choices.md) | Choices, reasons, rejected options, sources |
| [Windows installer](windows-installer.md) | Design of the future installer: preparation of the domain, roles, rules |

## Principles

1. **The standard comes first.** The design starts from RFC 7030 and the RFCs that update it. Lab observations check interoperability. They never restrict or replace standard behavior.
2. **A device adaptation is a profile option.** It must stay within what the RFCs allow, be off by default and be documented.
3. **AegisEST never signs certificates.** The authority signs them, holds its private keys and checks each request again.
4. **The process exposed to devices can neither revoke nor publish a CRL.**
5. **Refuse when in doubt.** If a check cannot be completed, no certificate is delivered.

## Overview

```mermaid
flowchart LR
    D[Devices] -->|"EST, HTTPS"| G
    O[Operators] -->|"Web interface"| S
    X[External tools] -->|"API"| S

    subgraph H[AegisEST server]
        G["Gateway process<br/>request identity"]
        S["Control process<br/>revocation identity"]
        DB[(Database)]
        G -->|"Local named pipe"| S
        S --- DB
    end

    subgraph C[Authority server]
        CA[AD CS]
        P["CRL publisher<br/>publication identity"]
        P -->|"Compare, publish"| CA
    end

    G -->|"Submit, retrieve"| CA
    S -->|"Read, revoke"| CA
    CA -->|"Publishes"| L[CRL distribution point]
    S -->|"Downloads and verifies"| L
```

- The **gateway** terminates TLS, speaks EST and submits requests to the authority. It has no access to the database.
- The **control process** owns the database. It decides whether a request may proceed, hosts the API and web interface, revokes certificates and verifies CRLs.
- The **CRL publisher** is a small service on the authority server. It does one thing: when AD CS has revoked a certificate that its last CRL lacks, ask for a new CRL. It has no exchange with the AegisEST server.

## Decisions already taken

| Subject | Decision |
|---|---|
| Language | C# on .NET 10 |
| Technical identities | Three: request, revoke, publish |
| Profiles | Web and 802.1X, kept separate |
| Banning | Revokes every unexpired certificate of the device, including those issued outside EST |
| Signature hash | SHA-256 accepted on the request, SHA-384 required on the certificate |

## Decisions validated on December 24, 2026

| No. | Question | Recommendation | Main cost |
|---|---|---|---|
| 1 | How are the three identities separated? | Two processes on the AegisEST server, plus a small publisher service on the authority server | One more component to install, on a sensitive server |
| 2 | Which database? | SQLite, single instance | No automatic failover |
| 3 | May a device renew with the same key? | Refused by default; allowed per profile, with a maximum key age | Departs from the initial rule of a new key for each renewal |

**On decision 1.** AD CS requires its administrator right to publish a CRL ([MS-CSRA permissions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538)). That right also allows the authority's configuration and access rights to be changed. It must therefore not be held by a server that devices can reach.

**On decision 3.** RFC 7030, section 4.2.2, allows both cases: the same key is a renewal, a new key is a rekey. Refusing the same key is therefore an AegisEST policy, not a requirement of the standard. Some devices cannot change their key when they renew, so an absolute refusal would exclude them.

## Defaults that can change later

These choices apply unless the maintainer objects:

- An expired certificate is refused. The operator reopens enrollment for that device with a code.
- Reinstating a device can require a second operator. Banning never does, because it must take effect immediately.
- An existing RSA certificate can authenticate a move to P-384, through a profile option that is closed after the migration.
- The web interface uses Blazor WebAssembly.
- The administration API is built in phase 3, because the phase 4 web interface depends on it. Phase 5 opens it to external tools.

The authority used in production is still to be chosen. An authority dedicated to devices is recommended, because it limits what a compromised AegisEST could reach.
