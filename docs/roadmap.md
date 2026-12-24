# Roadmap

Each phase is validated before the next one starts. No dates are announced.

| Phase | Content | Exit criterion |
|---|---|---|
| 0. Feasibility | Tests of real EST clients with a lab authority | At least two vendors renew with P-384 over EST |
| 1. Architecture | Interfaces, data model, security model, build and tests | Architecture documented and validated |
| 2. EST service | Enrollment, renewal and first AD CS adapter | Successful enrollment and renewal on a lab PKI |
| 3. Lifecycle | Inventory, revocation, banning, CRLs and resumable operations | A ban demonstrated through to CRL verification |
| 4. Web interface | Dashboard, devices, certificates and security center | Everyday operations possible without the command line |
| 5. API and integrations | Versioned API, OpenAPI and automation | An external tool uses the main features through the API alone |
| 6. Stable release | Security review, penetration, load and recovery tests | Technical and security validation |

**Current status:** the architecture of phase 1 was validated on December 24, 2026. Development has started with the libraries that need neither a device nor an authority: message encodings and request checks. The EST service itself (phase 2) still waits for the exit criterion of phase 0.

## Still to be proven

Nothing in this list is established:

- [ ] Actual device compatibility with EST.
- [ ] Automatic renewal on Cisco and Allied Telesis devices.
- [ ] P-384 requests from the clients concerned.
- [ ] Operation of the AD CS adapter with a gMSA.
- [ ] Compatibility of TameMyCerts, a request control module, with the target AD CS version.
- [ ] Effective identity checks by AD CS.
- [ ] Mapping of the certificate to an Active Directory account (SID) and 802.1X authentication with NPS.
- [ ] CRL publication and verification.
- [ ] Delta CRL handling.
- [ ] Effect of client revocation caches.
- [ ] TLS channel binding.
- [ ] Security of the banning operations.
- [ ] Privilege separation between the service, the web interface and AD CS.
- [ ] Operation of the generic components on several systems.

## Out of scope for the first release

- Replacing AD CS or managing the authority's private key.
- Replacing NDES for SCEP devices.
- Configuring devices or orchestrating their renewal.
- Storing device private keys.
