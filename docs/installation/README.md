# Installation

**There is no release, and AegisEST cannot be used in production.** It was tried once on an enterprise AD CS authority in a lab, with a test client. Use a lab authority, never your production one.

## Build the programs

With the .NET SDK named in [`global.json`](../../global.json), on Windows or Linux:

```
dotnet publish src/AegisEST.Service -c Release -r win-x64 --self-contained -o publish/control
dotnet publish src/AegisEST.Gateway -c Release -r win-x64 --self-contained -o publish/gateway
dotnet publish src/AegisEST.CLI -c Release -r win-x64 --self-contained -o publish/cli
dotnet publish src/AegisEST.CrlPublisher -c Release -r win-x64 --self-contained -o publish/publisher
```

Replace `win-x64` with `linux-x64` for Linux. The result needs neither .NET nor an Internet connection on the server.

## Try the control program

1. Write `control.json` from the [sample](../../samples/control.json). For a trial under your own account, remove `peerAccount`.
2. Import a [first device](../administration/README.md#import-profiles-and-devices).
3. Run `AegisEST.Service --config <absolute path>`. Stop it with Ctrl+C.

## Install on a Windows server

This procedure was followed on a lab server that is a member of a domain, with an enterprise issuing authority. Replace `EXAMPLE`, `example.com`, `SERVER` and the names of the authority. In production, use a server of its own.

The [installer](../architecture/windows-installer.md) replaces steps 2 to 4 with assistants. It is not signed yet, and was not tried in a domain yet. A deployment tool can use it [without a window](unattended.md).

### 1. Create the certificate template

In the Certificate Templates console, duplicate *Web Server*:

| Tab | Setting |
|---|---|
| Compatibility | Windows Server 2016 and Windows 10, set first |
| Request Handling | Purpose: *Signature* |
| Cryptography | Key storage provider, `ECDSA_P384`, 384 bits |
| Extensions | Application policies: server and client authentication |
| Subject Name | *Supply in the request* |
| Issuance Requirements | No manager approval |
| Security | *Read* and *Enroll* for the gateway account only, once it exists |

**Whoever can enroll with this template chooses the name in the certificate.** Check that no other user or group has *Enroll*. Then add the template to those issued by the authority.

The authority must sign with SHA-384, and publish its CRL over HTTP: `certutil -config "ca.example.com\Example CA" -getreg CA\CSP` and `-getreg CA\CRLPublicationURLs` show both.

### 2. Create the accounts

On a domain controller, in PowerShell. The domain needs a KDS root key (`Get-KdsRootKey`).

```powershell
New-ADServiceAccount -Name est-gateway -DNSHostName est-gateway.example.com -KerberosEncryptionType AES256 -PrincipalsAllowedToRetrieveManagedPassword 'SERVER$'
New-ADServiceAccount -Name est-control -DNSHostName est-control.example.com -KerberosEncryptionType AES256 -PrincipalsAllowedToRetrieveManagedPassword 'SERVER$'
```

| Account | Right to give | Where |
|---|---|---|
| `est-gateway` | *Read* and *Enroll* | The template |
| `est-gateway` | *Read* on the private key of the HTTPS certificate | Certificates console of the server, *Manage Private Keys* |
| `est-control` | *Issue and Manage Certificates*, nothing else | Properties of the authority, *Security* |

### 3. Prepare the server

Programs and data are kept apart, as Windows recommends:

| Folder | Content | Who can write |
|---|---|---|
| `C:\Program Files\AegisEST` | The published folders, as `control`, `gateway` and `cli` | Administrators |
| `C:\ProgramData\AegisEST` | [`control.json`](../../samples/control.json) and [`gateway.json`](../../samples/gateway.json) | Administrators |
| `C:\ProgramData\AegisEST\data` | The database and its backups | Administrators and the control account |
| `C:\ProgramData\AegisEST\logs\control`, `C:\ProgramData\AegisEST\logs\gateway` | The technical log of each program | Administrators and the account of the program |

The data and the logs can be in [other folders or on other partitions](../configuration/README.md#folders-and-partitions), such as `D:\AegisEST\data`. Then change their paths in the commands below and in the configuration files.

By default, any user can create files in `C:\ProgramData`. The commands below therefore remove the inherited rights: run them before writing any file there. In each configuration file, `peerAccount` is the account of the other program. If IIS already uses port 443, choose another one. In PowerShell as an administrator:

```powershell
New-Item -ItemType Directory 'C:\ProgramData\AegisEST\data','C:\ProgramData\AegisEST\logs\control','C:\ProgramData\AegisEST\logs\gateway'
icacls C:\ProgramData\AegisEST /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-control$:(OI)(CI)RX' 'EXAMPLE\est-gateway$:(OI)(CI)RX'
icacls C:\ProgramData\AegisEST\data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-control$:(OI)(CI)M'
icacls C:\ProgramData\AegisEST\logs\control /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-control$:(OI)(CI)M'
icacls C:\ProgramData\AegisEST\logs\gateway /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-gateway$:(OI)(CI)M'
New-EventLog -LogName Application -Source AegisEST.Service,AegisEST.Gateway
New-Service AegisEST.Service -StartupType Automatic -BinaryPathName '"C:\Program Files\AegisEST\control\AegisEST.Service.exe" --config C:\ProgramData\AegisEST\control.json'
New-Service AegisEST.Gateway -StartupType Automatic -BinaryPathName '"C:\Program Files\AegisEST\gateway\AegisEST.Gateway.exe" --config C:\ProgramData\AegisEST\gateway.json'
```

**Keep the double quotes around each program.** Without them, Windows would first look for a program named `C:\Program.exe`.

The lab used a single folder, `C:\AegisEST`. The folders above have not been tried yet.

The two SIDs are the local administrators and the system. Without the event sources, the messages of the services are lost, because their accounts cannot create them.

Before the first start, open the Services console and set the account of each service in *Log On*, as `EXAMPLE\est-control$` and `EXAMPLE\est-gateway$`, with empty passwords. The console also gives the account the right to log on as a service.

### Restart from the web interface

Optional. The *Services* page can restart both programs once Windows allows it. In PowerShell as an administrator:

```powershell
$sid = (New-Object Security.Principal.NTAccount 'EXAMPLE\est-control$').Translate([Security.Principal.SecurityIdentifier]).Value
$rights = (sc.exe sdshow AegisEST.Gateway | Where-Object { $_ }) -replace '^D:[A-Z]*', "`$0(A;;LCRPWP;;;$sid)"
sc.exe sdset AegisEST.Gateway $rights
sc.exe failure AegisEST.Service reset= 86400 actions= restart/5000/restart/5000/restart/5000
```

- The first three lines let the control account read the state of the gateway, start it and stop it, and nothing else.
- The last one has Windows start the control program again after a failure. It ends by itself as after a failure when an administrator restarts it. The *Recovery* tab of the Services console gives the same setting.

The restart is tried on a disposable server with the local system account. These rights, for a gMSA, have not been tried yet.

### Administration API

Optional. Add `administration` to [`control.json`](../configuration/README.md#administration-api). For Windows accounts, a domain administrator registers the name of the server for the account of the control program, so that Kerberos works:

```
setspn -S HTTP/est.example.com EXAMPLE\est-control$
```

This name must then not serve another website that uses Kerberos on the same server, whatever its port. If there is one, create another DNS name for AegisEST, as a host record and not an alias. The certificate must contain the name used. Give `est-control` *Read* on its private key.

People sign in to the web interface with the name and the password of their Windows account. The button *Use my Windows session* needs no password if the browser trusts the site: add the name of AegisEST to the policy `AuthServerAllowlist` of Edge or Chrome, or its address to the *Local intranet* zone of Windows, with a group policy. On the server itself, a checkbox of the assistant does it.

This part was followed in the same lab, with a separate DNS name because NDES already uses Kerberos on that server.

### 4. Install the CRL publisher

Optional, on the server of the authority. Publish `src/AegisEST.CrlPublisher` like the other programs. This step was followed on the authority of the same lab.

1. Create a third gMSA, `est-publish`, whose password only the server of the authority may retrieve. Give it *Manage CA* on the authority, and nothing else.
2. Copy the program to `C:\Program Files\AegisEST\publisher`. Prepare `C:\ProgramData\AegisEST` as above, with *Read* for `est-publish` only, and write [`publisher.json`](../../samples/publisher.json) there.
3. Create the event source and the service, then set the account in the Services console, as above:

```powershell
New-Item -ItemType Directory 'C:\ProgramData\AegisEST\logs\publisher'
icacls C:\ProgramData\AegisEST /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-publish$:(OI)(CI)RX'
icacls C:\ProgramData\AegisEST\logs\publisher /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-publish$:(OI)(CI)M'
New-EventLog -LogName Application -Source AegisEST.CrlPublisher
New-Service AegisEST.CrlPublisher -StartupType Automatic -BinaryPathName '"C:\Program Files\AegisEST\publisher\AegisEST.CrlPublisher.exe" --config C:\ProgramData\AegisEST\publisher.json'
```

The account needs *Manage CA* only: `certutil -getreg CA\Security`, on the server of the authority, shows the rights of each account.

### 5. Check

Import a [first device](../administration/README.md#import-profiles-and-devices), start both services, and read the Application event log. The gateway must say that it listens on its address. Then [open an enrollment](../administration/README.md#open-an-enrollment).

The [event numbers](../administration/README.md#watch-the-event-log) tell what to watch.
