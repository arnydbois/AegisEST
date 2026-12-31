# AegisEST.Installation

Work of the installation assistants, without their windows: checks of the values entered, configuration files, folders, rights, services and firewall. See the [design of the installer](../../docs/architecture/windows-installer.md).

- Nothing here gives a right on the domain or on the authority.
- Every step can be done again: it puts back what is needed, and keeps the settings that it does not know.
