# Windows installer

Design of the installer. **It is not complete**: the MSI and the three assistants exist, and are not signed yet. For the rest, follow the [installation guide](../installation/README.md).

| Part | State |
|---|---|
| MSI with both roles and the preparation of the domain, in English and in French | Written, and tried at each change on a disposable server: installation, update, removal |
| Assistant of the *EST server* role | Written. Its work on Windows is tried at each change on a disposable server, without a domain. Not tried yet with gMSAs and in a domain |
| Assistant of the *Publisher* role | Written, and tried in the same way |
| Assistant that prepares the domain | Written. Its work is tried at each change on a disposable Samba domain. Not tried yet with a domain controller of Windows |
| The same work [without a window](../installation/unattended.md), for a deployment tool | Written, and tried in the same way |
| Signature | To do, for the first public release. Until then, an installer is only given for trials |

## Three steps

An installation touches three places, with different administrators. A single signed MSI covers the servers, with a choice of role, so that both roles always have the same version. A separate assistant prepares the domain. The same MSI installs it alone, on any computer.

| Step | Where | Who | Result |
|---|---|---|---|
| 1. Prepare the domain | Any computer of the domain. Nothing is installed on the domain controller | Domain administrator, once | DNS name, three gMSAs, SPN, access groups |
| 2. *Publisher* role | Server of the authority | Administrator of AD CS | Service that publishes the CRL |
| 3. *EST server* role | Dedicated server | Administrator of the server | Gateway, control program, web interface |

Each step checks what the previous one had to do, and says what is missing. No PowerShell command has to be typed.

### 1. Prepare the domain

In the MSI, choose *Preparation of the domain* and nothing else. It adds no service, and can be removed afterwards. The assistant works through LDAP, signed and encrypted, under the account of the administrator who opens it.

It shows everything that it will create, and waits for a confirmation. It can be run again: what already exists is kept, and what is missing is added. If one point is refused, nothing is created.

- **EST server**: its name and its IPv4 address. The assistant fills them in when the role *EST server* is installed on the same computer.
- **DNS name** of the web interface, as a host record. With an alias (CNAME), a browser can ask Kerberos for the name of the server instead. If the domain does not hold the zone, the assistant says which record to create.
- **gMSAs**: gateway, control program and CRL publisher. Only the server that uses an account may retrieve its password. If the account exists, the server is added to the ones that can use it. The domain needs a KDS root key: Windows has no window to create it, so `Add-KdsRootKey -EffectiveImmediately` must be typed once on a domain controller if no gMSA was ever used.
- **SPN** `HTTP/<name>` on the account of the control program. The assistant refuses a name that another account already has.
- **Access groups**: for each role (reader, operator, administrator), either **create a group** or **enter the name of an existing group**. An existing group is checked in the directory and is not changed. Its members are shown, because they all receive the role. It must be a security group of the same domain.

At the end, it reminds of the rights that an administrator of AD CS gives to each account. It never gives them itself.

### The MSI and the assistant

The MSI only writes the programs. An assistant, opened at the end, does what depends on the server and on the domain: accounts, rights, certificates, ports, configuration and services. The pages of an MSI cannot check these values well, and the assistant can be opened again later to change them.

| Moment | What the MSI does |
|---|---|
| Installation | Writes the programs of the chosen role, and declares their sources in the event log. Creates no service |
| Update | Finds the folder and the role again, stops the services, replaces every program, then starts the services again. Their account and their settings do not change |
| Services of an installation by hand, in another folder | Tries to start them again, until the assistant moves them. If their programs are gone, the installation goes on |
| Older version | Refused: it could not read the database |
| Failure | Puts the previous version back |
| Removal | Removes the programs, the services, the shortcut on the desktop and the trusted site of the browsers. Never touches the configuration, the data or the logs |

After a first installation, its last page offers to open the assistant. It stays in the Start menu, as *Configure AegisEST*. The one of the domain is there as *Prepare the domain for AegisEST*, if it was chosen.

It is built on Windows with [WiX Toolset](https://github.com/wixtoolset/wix) 5, one file for each language:

```
dotnet build installer -c Release -p:ProductVersion=0.1.42
```

### 2. *Publisher* role

The assistant creates the folders of the program and its service with its gMSA. An administrator of AD CS gives *Manage CA* to this account. The assistant checks that the authority is on this server, and that the account has this right without *Issue and Manage Certificates*. It only warns: the service starts, and publishes once the right is given.

If both roles are on the same server, the assistant asks which one to configure.

### 3. *EST server* role

The assistant creates the folders with their rights and both services with their gMSAs. It then sets:

- the HTTPS certificates, chosen among those of the server or [requested from the authority](#https-certificates), and the right to read their private key;
- the rights on the files, so that each program only reads its own configuration;
- the ports and the Windows firewall, limited to the networks entered;
- the names of the access groups from step 1;
- the rights that let the web interface [restart the services](../installation/README.md#restart-from-the-web-interface).

Before it changes anything, it checks the values, then what the other administrators had to prepare:

| Check | Result when it fails |
|---|---|
| Accounts and access groups exist, certificates are on the server | The installation is refused, because the services could not start |
| This server can use both gMSAs | Warning |
| The certificates are valid, and the one of the web interface contains its name | Warning |
| The ports are free | The installation is refused, for the same reason |
| The DNS name leads to this server, and is not an alias | Warning |
| The DNS name is not the one of the server itself, if IIS is there | Warning |
| `HTTP/<name>` belongs to the account of the control program | Warning |
| The authority is in the domain, and the gateway may enroll with at least one of its templates | Warning |

It cannot check the right *Issue and Manage Certificates* of the control program, and reminds of it at the end.

**On a server already configured**, it finds the configuration files from the services, and shows their values. What it does not know, such as the CRLs or the syslog server, is kept. The new files go to the folder of the configuration. The folders of the data and of the logs cannot be changed there, because the database would not follow.

After a failure, it names the step and its cause. The administrator corrects it and starts the installation again: each step can be repeated.

The CRLs, the profiles and the devices are then added in the web interface.

### HTTPS certificates

On a new server, the button *Request a certificate* asks the authority for it. The request is sent at once, before the installation, under the account of the administrator who opened the assistant. Neither AegisEST nor its accounts get a right on these templates.

- **Templates:** only those that this authority publishes, for the authentication of a server, where the request supplies the name, without approval by a manager, and where the administrator may enroll. Those with an elliptic curve come first.
- **Key:** created on the server, in the store of the computer, and not exportable. Its algorithm and its size are those of the template, with 3072 bits at least for RSA.
- **Refusal:** the reason of the authority is shown, and the key is deleted.

## Rules

- AegisEST never gives itself a right on the domain or on the authority. An administrator gives it, and the installer checks it.
- Programs go to `C:\Program Files\AegisEST`. Configuration, data and logs go to `C:\ProgramData\AegisEST`.
- Nothing has to stay on the disk of Windows. A page of the installer chooses the folder of the programs, such as `D:\AegisEST`. The assistant then proposes `D:\AegisEST-data` for the configuration, the data and the logs. The database and the logs can also go elsewhere.
- The folder of the programs is only for AegisEST. The installer closes it: only the system and the administrators write in it, because any user could otherwise replace the program of a service. A whole disk is refused.
- An update keeps the configuration and the data. If the new version changes the tables of the database, the control program first copies it to the same folder, with the end `.bak`. An older version cannot open the changed database: to go back, restore this copy.
- Each configuration file can only be read by the program that uses it. The previous one is kept next to it, with the end `.old`.
- Removing the program also removes its services and its rules in the firewall. It keeps the database and the audit log.
