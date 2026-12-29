# Windows installer

Design of the future installer. **Nothing of it exists yet**: it will be developed once the programs are complete and validated. Until then, follow the [installation guide](../installation/README.md).

## Three steps

An installation touches three places, with different administrators. A single signed MSI covers the servers, with a choice of role, so that both roles always have the same version. A small separate assistant prepares the domain.

| Step | Where | Who | Result |
|---|---|---|---|
| 1. Prepare the domain | Any computer of the domain. Nothing is installed on the domain controller | Domain administrator, once | DNS name, three gMSAs, SPN, access groups |
| 2. *Publisher* role | Server of the authority | Administrator of AD CS | Service that publishes the CRL |
| 3. *EST server* role | Dedicated server | Administrator of the server | Gateway, control program, web interface |

Each step checks what the previous one had to do, and says what is missing. No PowerShell command has to be typed.

### 1. Prepare the domain

The assistant shows everything that it will create, and waits for a confirmation. It can be run again: what already exists is kept.

- **DNS name** of the web interface, as a host record. With an alias (CNAME), a browser can ask Kerberos for the name of the server instead.
- **gMSAs**: gateway, control program and CRL publisher. Only the server that uses an account may retrieve its password.
- **SPN** `HTTP/<name>` on the account of the control program. The assistant refuses a name that another account already has.
- **Access groups**: for each role (reader, operator, administrator), either **create a group** or **enter the name of an existing group**. An existing group is checked in the directory and is not changed. Its members are shown, because they all receive the role.

### 2. *Publisher* role

The installer writes the program, its folders and its service with its gMSA. An administrator of AD CS gives *Manage CA* to this account. The installer checks that it has this right, and no other on the authority.

### 3. *EST server* role

The installer writes the programs, the folders with their rights and both services with their gMSAs. It then sets:

- the HTTPS certificates, chosen among those of the server, and the right to read their private key;
- the rights on the files, so that each program only reads its own configuration;
- the ports and the Windows firewall, limited to the networks entered;
- the names of the access groups from step 1;
- the rights that let the web interface [restart the services](../installation/README.md#restart-from-the-web-interface).

It also checks that the certificate template exists and that the gateway may enroll with it. Profiles and devices are then added in the web interface.

## Rules

- AegisEST never gives itself a right on the domain or on the authority. An administrator gives it, and the installer checks it.
- Programs go to `C:\Program Files\AegisEST`. Configuration, data and logs go to `C:\ProgramData\AegisEST`, or to other folders chosen during the installation.
- An update keeps the configuration and the data, and makes a backup of the database first.
- Removing the program keeps the database and the audit log, unless the administrator asks otherwise.
