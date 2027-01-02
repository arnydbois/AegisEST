# Installation without a window

For a deployment tool, such as Ansible. The MSI and the three [assistants](../architecture/windows-installer.md) can work without a window and without a question, with the settings of a JSON file. The assistants and this way of working share the same code: same checks, same steps, same result.

**State:** tried at each change on disposable servers: the silent MSI, the refusals of the program, the work on Windows with accounts that are not gMSAs, and the preparation of a Samba domain. A complete installation in a Windows domain, with gMSAs, has not been tried yet.

| Step | Where | Command |
|---|---|---|
| 1. Prepare the domain | One computer of the domain, as a domain administrator | MSI with `ADDLOCAL=Domain`, then `setup-domain.json` |
| 2. CRL publisher | Server of the authority | MSI with `ADDLOCAL=Publisher`, then `setup-publisher.json` |
| 3. EST server | Dedicated server | MSI with `ADDLOCAL=Server`, then `setup-server.json` |

Between steps 1 and 2, an administrator of AD CS gives the [rights on the authority and on the template](README.md#2-create-the-accounts). AegisEST never gives them itself. The HTTPS certificates must be in the *Personal* store of the computer, with their private key.

## 1. Install the programs

```
msiexec /i AegisEST.msi /qn /norestart /l*v C:\Temp\aegisest.log ADDLOCAL=Server INSTALLFOLDER="D:\AegisEST"
```

| Property | Value |
|---|---|
| `ADDLOCAL` | `Server`, `Publisher` or `Domain`. Without it, a first installation takes `Server` |
| `INSTALLFOLDER` | Folder that is only for AegisEST. Without it, `C:\Program Files\AegisEST`. A whole disk is refused |

- **Update:** give the new MSI without these two properties. It finds the role and the folder again, stops the services, replaces the programs and starts the services again. The configuration and the data are kept.
- **Older version:** refused.
- **Exit codes** are those of Windows Installer: 0 for a success, 3010 for a success that needs a restart, and another value for a failure, explained in the log.
- The MSI is not signed yet.

With the Ansible module `win_package`, these properties go in `arguments`. The product code changes with each version.

## 2. Write the settings

Start from a sample: [`setup-server.json`](../../samples/setup-server.json), [`setup-publisher.json`](../../samples/setup-publisher.json) or [`setup-domain.json`](../../samples/setup-domain.json).

- `role` is `server`, `publisher` or `domain`.
- Names are case-sensitive. An unknown name, a name written twice or a value of the wrong type is refused.
- A setting that is not in the file keeps its current value on this server, or its usual one at a first installation.
- **There is no secret in this file.** The accounts are gMSAs, whose password Windows manages, and the certificates are named by their thumbprint.

### Role `server`

| Setting | Value | Usual value |
|---|---|---|
| `controlAccount`, `gatewayAccount` | gMSA, as `EXAMPLE\\est-control$` | Required |
| `authority` | `server\\name of the authority` | Required |
| `gatewayListen` | Address and port of the devices | `0.0.0.0:443` |
| `webListen` | Address and port of the web interface | `0.0.0.0:8444` |
| `gatewayCertificate`, `webCertificate` | Thumbprint | Required |
| `gatewayNetworks`, `webNetworks` | List of networks for the Windows firewall. `["*"]` is every address | Required |
| `webName` | DNS name of the web interface, for the checks. It is not stored, except for the two options below | Required at each run |
| `desktopShortcut` | `true` for a shortcut to the web interface on the desktop of every user of this server, `false` to remove it | No shortcut |
| `windowsSignIn` | `true` to let the browsers of this server sign in with the Windows session of their user, `false` to stop it. It puts `webName` in the *Local intranet* zone, for every user of this server. An open browser must be closed first. A name of two labels, as `example.com`, also covers the names below it | Not changed |
| `administrators`, `operators`, `readers` | Lists of groups or accounts, as `EXAMPLE\\group` | One administrator at least |
| `database` | Path of the database | `C:\ProgramData\AegisEST\data\aegisest.db` |
| `controlLogs`, `gatewayLogs` | Folders of the technical logs | In `C:\ProgramData\AegisEST\logs` |

If the programs are on another disk, the usual folders are in `AegisEST-data` on that disk, as `D:\AegisEST-data`. Once installed, the database and the logs cannot be moved this way, because the files would not follow.

### Role `publisher`

| Setting | Value | Usual value |
|---|---|---|
| `publisherAccount` | gMSA, as `EXAMPLE\\est-publish$` | Required |
| `authority` | Authority of this server, as `server\\name of the authority` | Required |
| `publisherLogs` | Folder of the technical log | `C:\ProgramData\AegisEST\logs\publisher` |

### Role `domain`

| Setting | Value | Usual value |
|---|---|---|
| `webName` | DNS name of the web interface | Required |
| `webAddress` | IPv4 address of the EST server | Required |
| `estServer`, `authorityServer` | Names of the computers, without the domain | Required |
| `controlName`, `gatewayName`, `publisherName` | Names of the gMSAs, without the domain and the dollar sign | `est-control`, `est-gateway`, `est-publish` |
| `administratorGroup`, `operatorGroup`, `readerGroup` | `{ "name": "...", "exists": false }`. With `true`, the group must already exist | `AegisEST-Administrators`, `AegisEST-Operators`, `AegisEST-Readers` |

## 3. Apply the settings

As an administrator of the server, or as a domain administrator for the role `domain`:

```
"D:\AegisEST\setup\AegisEST.Setup.exe" --unattended C:\Temp\setup-server.json --report C:\Temp\report.json
```

| Option | Effect |
|---|---|
| `--unattended <file>` | Settings file |
| `--report <file>` | Report, replaced at each run. Its folder must exist |
| `--check` | Checks everything and announces the changes, without making any |
| `--strict` | A warning also prevents the installation |
| `--language <culture>` | Language of the messages, as `fr-FR`. English without it. The codes never change |

`AegisEST.Setup.exe` is a program with windows, so an interactive console does not wait for its end. Ansible (`win_command`) does. In PowerShell, use `Start-Process -Wait -PassThru` and read `ExitCode`.

**It can be run again.** The configuration files, the rights on the folders and the keys, the services, the firewall rules, the shortcut and the trusted site are compared with the settings. If nothing differs and the services run, nothing is changed and no service restarts. Otherwise all the steps are done again, and the services restart once. What the file does not know, such as the CRLs or the syslog server, is kept.

### Exit codes

| Code | `result` | Meaning | Changed something |
|---|---|---|---|
| 0 | `succeeded` | The settings are in place, or can be with `--check` | See `changed` |
| 1 | `unexpectedError` | Something that was not planned, probably a defect | See `changed` |
| 2 | `settingsRefused` | The command, the file or a setting is wrong. See `problems` | No |
| 3 | `prerequisiteMissing` | Something must be prepared first: account, group, certificate, port, program, or a warning with `--strict`. See `findings` | No |
| 4 | `stepFailed` | A step failed. See `failure`. Correct its cause and run again | See `changed` |

With a wrong command or a report that cannot be written, the code is 2 and there is no new report.

### Report

```json
{
  "format": 1,
  "role": "server",
  "check": false,
  "result": "succeeded",
  "exitCode": 0,
  "changed": true,
  "changes": ["stop", "configuration", "firewall", "start"],
  "problems": [],
  "findings": [
    {
      "level": "warning",
      "code": "UnknownName",
      "values": ["pki-admin.example.com"],
      "message": "The DNS does not know the name pki-admin.example.com."
    }
  ],
  "failure": null
}
```

| Name | Content |
|---|---|
| `result`, `exitCode` | As above. Both are `null` while the program works, or if it was stopped |
| `changed` | Whether something was changed. With `--check`, whether something would be. After a failure, `true` as soon as a step began |
| `changes` | What had to change: `stop`, `folders`, `configuration`, `keys`, `services`, `firewall`, `shortcut`, `trust`, `start`, and for the domain `accounts`, `principal`, `groups`, `address`. `stop` means that running services restart |
| `problems` | Refused settings: `setting`, `code`, `value`, `message` |
| `findings` | Results of the checks: `level` (`good`, `planned`, `warning`, `error`), `code`, `values`, `message` |
| `failure` | `step` and `message`. `step` is `null` if the failure is not in a step |

Read the codes, not the messages: the messages can be reworded. `format` grows if a name is removed or changes its meaning. New names can appear at any time.

## On a server that already has NDES

AegisEST can share a server with NDES in a lab. In production, use a server of its own. Two things must not be shared:

- **The port.** IIS already uses the port 443, even for another name or another address. Choose another one in `gatewayListen`, as `0.0.0.0:8443`, and configure the devices with it. The same goes for `webListen`. If a port is taken, the installation stops with the code 3 and the finding `UsedPort`, before any change.
- **The name of the web interface.** NDES uses the Kerberos name of the server. Give AegisEST a DNS name of its own in `webName`, as a host record and not an alias: the role `domain` creates it. With the name of the server itself, the finding `ServerName` is a warning.
