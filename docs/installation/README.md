# Installation

**There is no release, and AegisEST cannot be used in production.** The connection to AD CS has only been tried on a standalone authority, without a domain. Use a lab authority, never your production one.

## Build the programs

With the .NET SDK named in [`global.json`](../../global.json), on Windows or Linux:

```
dotnet publish src/AegisEST.Service -c Release -r win-x64 --self-contained -o publish/control
dotnet publish src/AegisEST.Gateway -c Release -r win-x64 --self-contained -o publish/gateway
dotnet publish src/AegisEST.CLI -c Release -r win-x64 --self-contained -o publish/cli
```

Replace `win-x64` with `linux-x64` for Linux. The result needs neither .NET nor an Internet connection on the server.

## Try the control program

1. Write `control.json` from the [sample](../../samples/control.json). For a trial under your own account, remove `peerAccount`.
2. Import a [first device](../administration/README.md#import-profiles-and-devices).
3. Run `AegisEST.Service --config <absolute path>`. Stop it with Ctrl+C.

The installation as Windows services, with their accounts, will be described once it has been tested on a lab server.
