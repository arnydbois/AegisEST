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

Put the three published folders in `C:\AegisEST`, as `control`, `gateway` and `cli`, and create `C:\AegisEST\data`. Write [`control.json`](../../samples/control.json) and [`gateway.json`](../../samples/gateway.json) next to each program, each with the account of the other one in `peerAccount`. If IIS already uses port 443, choose another one. Then, in PowerShell as an administrator:

```powershell
icacls C:\AegisEST /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-control$:(OI)(CI)RX' 'EXAMPLE\est-gateway$:(OI)(CI)RX'
icacls C:\AegisEST\data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'EXAMPLE\est-control$:(OI)(CI)M'
New-EventLog -LogName Application -Source AegisEST.Service,AegisEST.Gateway
sc.exe create AegisEST.Service binPath= 'C:\AegisEST\control\AegisEST.Service.exe --config C:\AegisEST\control\control.json' start= auto
sc.exe create AegisEST.Gateway binPath= 'C:\AegisEST\gateway\AegisEST.Gateway.exe --config C:\AegisEST\gateway\gateway.json' start= auto
```

The two SIDs are the local administrators and the system. Without the event sources, the messages of the services are lost, because their accounts cannot create them.

Before the first start, open the Services console and set the account of each service in *Log On*, as `EXAMPLE\est-control$` and `EXAMPLE\est-gateway$`, with empty passwords. The console also gives the account the right to log on as a service.

### 4. Install the CRL publisher

Optional, on the server of the authority. Publish `src/AegisEST.CrlPublisher` like the other programs. This step was tried on a disposable authority under an administrator account, not yet as a service with its own gMSA.

1. Create a third gMSA, `est-publish`, whose password only the server of the authority may retrieve. Give it *Manage CA* on the authority, and nothing else.
2. Copy the program to a folder that only administrators can change, and that `est-publish` can read. Write [`publisher.json`](../../samples/publisher.json) next to it.
3. Create the event source and the service, then set the account in the Services console, as above:

```powershell
New-EventLog -LogName Application -Source AegisEST.CrlPublisher
sc.exe create AegisEST.CrlPublisher binPath= 'C:\AegisEST\publisher\AegisEST.CrlPublisher.exe --config C:\AegisEST\publisher\publisher.json' start= auto
```

### 5. Check

Import a [first device](../administration/README.md#import-profiles-and-devices), start both services, and read the Application event log. The gateway must say that it listens on its address. Then [open an enrollment](../administration/README.md#open-an-enrollment).
