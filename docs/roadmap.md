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

**Current status:** the architecture of phase 1 was validated on December 24, 2026. The exit criterion of phase 0 was met on December 25, 2026: two vendors renewed a P-384 certificate over EST ([results](interoperability/README.md#results)). Phase 2 is in progress. The HTTPS service, the enrollment and renewal decisions and the database exist and are tested, as two programs and an administration command. The gateway submits requests to AD CS, which was tried on a disposable standalone authority, then on an enterprise authority in a lab, with a template and one gMSA for each program, CRL publisher included. The control program checks the CRL before each renewal. Phase 3 has started: a banned device is refused at once and its certificates are revoked in AD CS, then looked for in the CRL. A separate program publishes the CRL. The control program compares its database with the records of the authority. Sensitive operations are recorded in an audit log that reveals later changes, with a copy on a syslog server. An administration API manages profiles and devices, and reads the inventory and the audit log.

## Still to be proven

Items that are not checked are not established:

- [x] Enrollment, renewal by command and ban of an Allied Telesis IE340 with AegisEST itself.
- [ ] Renewal without a command with AegisEST itself. An Allied Telesis IE340 [does not do it](tested-devices/network/allied-telesis.md#with-a-subordinate-authority) when a subordinate authority signs. A Cisco switch and other devices remain to be tried.
- [x] Automatic renewal on one Cisco and one Allied Telesis model.
- [ ] Behavior of these devices after a long outage of the service.
- [x] P-384 requests from these two models.
- [x] Operation of the AD CS adapter with a gMSA, for enrollment, renewal and revocation.
- [ ] Compatibility of TameMyCerts, a request control module, with the target AD CS version.
- [ ] Effective identity checks by AD CS.
- [ ] Mapping of the certificate to an Active Directory account (SID) and 802.1X authentication with NPS.
- [x] A ban followed through to the CRL, on a standalone and an enterprise AD CS authority. On the enterprise authority, the publisher did it without any action, and AegisEST saw the certificates in the CRL a minute later.
- [x] Revocation with an account limited to *Issue and Manage Certificates*.
- [x] CRL publication after a revocation, on a standalone AD CS authority.
- [x] CRL publication with an account limited to *Manage CA*, on an enterprise AD CS authority.
- [x] CRL verification, with CRLs made by OpenSSL and .NET.
- [x] CRL verification with a standalone AD CS authority.
- [x] Enrollment and renewal with a P-384 template on an enterprise AD CS authority, with a test client.
- [x] Refusal by an enterprise authority when the account of the gateway may not enroll. The device receives a clear refusal, and its code works again once the right is given.
- [x] Revocation refused by an enterprise authority when a right is missing: the failure is recorded, and AegisEST tries again by itself.
- [x] The same revocation, once the right is given back: it passed without any action in AegisEST.
- [x] Enrollment and renewal of 3,000 devices, 200 at once, with a simulated authority ([measures](administration/README.md#number-of-devices)).
- [ ] The same load with AD CS, on Windows.
- [x] Reading of the records, on a standalone AD CS authority.
- [x] Reading of the records of an enterprise authority, where templates have numbers. AegisEST reported two certificates requested without it, and none of its own.
- [x] Copy of the audit log on a syslog server, with rsyslog on Linux.
- [x] Administration API with client certificates, on Linux and Windows.
- [x] Administration API and web interface with Kerberos, in a domain.
- [x] Sign-in with a name and a password in the web interface, in a domain.
- [x] Web interface in Chrome, on Linux and Windows, with client certificates.
- [x] Delta CRL reading, with CRLs made for the tests.
- [ ] Delta CRL reading with an AD CS authority.
- [x] Restore of a backup, with the records of an enterprise AD CS authority.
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
