<img src="docs/images/aegisest-icon.svg" alt="AegisEST icon: a shield holding a certificate seal and two renewal arrows" width="128" height="128">

# AegisEST

Open source EST gateway (RFC 7030) for Microsoft AD CS: certificate enrollment, renewal and revocation.

Website: [arnydbois.github.io/AegisEST](https://arnydbois.github.io/AegisEST/)

> **Project status: early development.** Enrollment, renewal and revocation work in a lab, on an enterprise AD CS authority and with a test client. No network device has been tried with AegisEST yet. There is no release. The documents describe what the project aims for, not what works today. Everything still to be proven is listed in the [roadmap](docs/roadmap.md#still-to-be-proven).

## Why AegisEST

Switches, Wi-Fi access points, firewalls, IP cameras and other network devices rely more and more on X.509 certificates. AD CS, the Windows Server certification authority, does not offer a complete EST gateway that would let them renew those certificates over this protocol.

AegisEST aims to provide that gateway, along with the tools to operate it:

- an EST service that conforms to RFC 7030;
- an inventory of authorized devices and their identities;
- certificate revocation, device banning and verification of the published CRL;
- a web administration interface and a documented API;
- an audit log of sensitive operations.

## Principles

1. **PKI security comes before ease of integration.** Initial enrollment is closed by default, and a device never freely chooses its own identity.
2. **AegisEST is not a certification authority.** The authority signs the certificates and is the only one to hold its private keys.
3. **AegisEST stands alone.** It does not depend on any orchestrator. External tools use its API.
4. **The core is independent of the authority and the operating system.** AD CS is the first planned adapter.

## Documentation

| Document | Content |
|---|---|
| [Architecture](docs/architecture/README.md) | Modules, flows and proposed choices |
| [Security](docs/security/README.md) | Privilege separation, enrollment, banning, CRLs |
| [Tested devices](docs/tested-devices/README.md) | Commands and procedure for Cisco and Allied Telesis switches |
| [Interoperability](docs/interoperability/README.md) | Device test method and target RFCs |
| [Roadmap](docs/roadmap.md) | Phases, exit criteria and what is still to be proven |

The [documentation index](docs/README.md) also lists the guides to come.

## Repository layout

| Folder | Planned content |
|---|---|
| [`src/`](src/README.md) | Product modules |
| [`tests/`](tests/README.md) | Unit, protocol, integration, security and interoperability tests |
| [`docs/`](docs/README.md) | Documentation |
| [`samples/`](samples/README.md) | Fictitious configuration examples |
| [`scripts/`](scripts/README.md) | Build and release scripts |
| [`site/`](site/index.html) | Project website, published by GitHub Pages |

## Contributing

Start with the [contribution guide](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow the [security policy](SECURITY.md) and do not open a public issue.

## License

AegisEST is released under the [Apache License 2.0](LICENSE).
