# AegisEST.Installation

Work of the installation assistants, without their windows: checks of the values entered, configuration files, folders, rights, services and firewall. Also the accounts, groups and DNS name that the domain needs. See the [design of the installer](../../docs/architecture/windows-installer.md).

- The HTTPS certificates can be requested from AD CS, under the account of the administrator. AegisEST has no right for it.
- Nothing here gives a right on the authority. In the domain, only the assistant opened by a domain administrator creates something: gMSAs, their Kerberos name, groups and a DNS name.
- The same work can be done [without a window](../../docs/installation/unattended.md). Its report and its exit codes are read by other programs: their meaning never changes.
- Every step can be done again: it puts back what is needed, and keeps the settings that it does not know.
