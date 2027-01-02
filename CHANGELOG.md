# Changelog

Notable changes to the project are recorded in this file.

## Unreleased

### Added

- Public design documentation: architecture, security, interoperability and roadmap.
- Technical architecture: modules, interfaces, EST flows, data model, security model, conformance matrix and technology choices.
- Repository structure.
- Build, automated tests on Linux and Windows.
- `AegisEST.Protocol`: request paths, base64 bodies, certs-only responses and request attributes.
- `AegisEST.Security`: request reading, request policy, renewal name comparison and channel binding check.
- `AegisEST.CA`, `AegisEST.Inventory` and `AegisEST.Enrollment`: enrollment and renewal decisions, single-use codes, certificate checks before delivery, attempt limits and search for late renewals.
- `AegisEST.Storage`: SQLite database with migrations and backups.
- `AegisEST.Gateway`: HTTPS listener and EST operations.
- `AegisEST.Channel`, `AegisEST.Service` and `AegisEST.CLI`: protected local channel, control program, gateway program, configuration files, and commands to import devices and open enrollment.
- `AegisEST.Revocation`: CRL reading and verification before each renewal.
- `AegisEST.CA.ADCS`: submission of requests to AD CS and retrieval of their result, tested on a disposable authority.
- `AegisEST.Lifecycle`: commands to ban, reinstate, disable and enable a device. The control program revokes its certificates in AD CS, tries again after a failure, and looks for them in the CRL.
- Installation guide for Windows services with one gMSA each, tried on an enterprise AD CS authority in a lab.
- `AegisEST.CrlPublisher`: program for the server of the authority, which publishes the CRL when it lacks a revoked certificate. AegisEST reads the CRL every minute while it waits for one.
- Page of the settings in the web interface. An administrator changes the addresses of the CRLs, the syslog server and the retention of the audit log there. Each value is tried before it is saved, and used after a restart of the control program.
- The assistant of the EST server can let the browsers of this server sign in with the Windows session.
- The sign-in page explains what to do when the browser does not give the Windows session.
- The assistant of the EST server can create a shortcut to the web interface on the desktop of every user of the server.
- The assistant of the EST server can request its HTTPS certificates from the authority, under the account of the administrator.
- On the EST server, the assistant that prepares the domain fills in the name and the address of the server.
- Backup of the database, check and export of the audit log in the web interface.
- State of the services in the web interface, with their restart by an administrator.
- Certificate and fingerprints of each authority in the web interface, to copy or download when a device is configured, one by one or as a whole chain.
- First part of the Windows installer: an MSI with the *EST server* and *Publisher* roles, which writes, updates and removes the programs.
- Assistant that configures the EST server, in English and in French: accounts, certificates, ports, firewall, access groups, folders with their rights, and services. It checks what the domain must provide before it changes anything. A second one configures the CRL publisher on the server of the authority.
- Assistant that prepares the domain: managed accounts, Kerberos name, access groups, new or existing, and DNS name. It shows what it will create, and keeps what exists.
- [Installation without a window](docs/installation/unattended.md), for a deployment tool: settings in a JSON file, check alone, report and documented exit codes. The same settings can be applied again without any change or restart.
- The programs, the configuration, the data and the logs can all be on another disk than Windows. The installer closes the folder of the programs to the other users.
- Tabs on the page of a device: certificates in use, old certificates, authorized identity and history. The menu stays in the window on a long page, with Administration at the same place.
- Hour of the start and the end of each certificate on the page of a device, with its content, to copy or download.
- Link of an unknown certificate to a device, from the web interface or the API. A ban of the device then revokes it too.
- Sign-in page with the name of the product and of the server. The name and the password of a Windows account are typed in the page, and the session can be closed.
- Automatic stop of the issuance after the restore of a backup, until the records of the authority were read and an administrator resumes it. New command `aegisest restored`, for copies made with another tool.
- Delta CRLs, with the setting `deltaCrls`. A certificate revoked at the authority is refused without waiting for the next complete CRL.
- Folder of the technical log, chosen for each program on any partition, with one file a day.
- Retention period of the audit log. A removal is recorded, waits for the syslog server, and leaves a log that can still be checked.
- Test server: the two programs with a simulated authority, on Linux and Windows, for the automated tests of EST clients.
- First interoperability results, for two vendors.
- Guides to configure EST on Cisco and Allied Telesis switches.
- Contribution rules, security policy and code of conduct.
- Header in each file written by hand, and more comments in the code. The rule is in `CONTRIBUTING.md`.
- `.gitignore` rules that exclude keys, certificates, local configuration and network captures.
- Measure of the enrollment and renewal of thousands of devices at once.
- Project icon, with a simplified version for sizes of 32 px and below.
- Project website, published by GitHub Pages.

### Security

- Accepted domains for each profile. An operator can no longer give a device a name outside of them, such as the name of a server. A profile without a domain has no limit, as before: fill them in.
- One address can no longer take all the connections of the gateway or of the administration port: 50 at most, whatever the total.
- In the sign-in page, a name written with accents or wide letters counts as the same account. It could otherwise give more attempts than the limit.
- The security documentation says which protections do not exist yet.

### Fixed

- The assistant explains how to write a network, with its mask in CIDR form.
- The installer no longer fails when Windows still knows the services of an installation by hand, whose programs were deleted.
- The last page of the assistant asks for a profile before the addresses of the CRLs, which are refused without one.
- The assistant of the EST server refuses a port that another program uses, such as IIS. It only warned before, and the services then failed to start.
- When the authority refuses a request, the device receives the HTTP status 502, and no longer 403. A wrong setting of the authority no longer looks like a ban of every device.
- In the audit log of the web interface, a failed revocation is no longer called "Certificate revoked", nor a refusal "Certificate issued".
- In French, the web interface also translates the explanation of a mistake, the problems of the CRLs and the details of the audit log. The log itself stays in English, as does its copy sent to a syslog server.
- A name of a device that is not valid is named in the refusal, without a message from the system.
- The web interface explains that the browser is too old, instead of only showing the name of the product.
- A certificate request is refused when its public key declares unused bits. The same key could otherwise be written in two ways, and pass for a new one.
- The administration API answers 400, and no longer 500, when a list contains `null`.
- Many sources that fail at once no longer slow down the limit on attempts and the record of refusals.
- Leaving the page of a device during an action no longer stops the web interface.
