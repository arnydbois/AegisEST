# Configuration

Each program reads one JSON file, given with `--config`. Without it, the control program reads `control.json` and the gateway reads `gateway.json` in their own folder. Comments are allowed.

An unknown or missing setting stops the program with a message that names it. These files contain no secret. Use absolute paths, because a Windows service does not start in its own folder. Complete examples are in [samples](../../samples/README.md).

## Control program

| Setting | Meaning |
|---|---|
| `database` | Path of the database. It is created if it does not exist |
| `channel.address` | Name of the pipe on Windows, path of the socket elsewhere |
| `channel.peerAccount` | Windows only: account of the gateway, the only other account admitted. Without it, both programs must run under the same account |

## Gateway

| Setting | Meaning |
|---|---|
| `listen` | IP address and port, such as `192.0.2.1:443` or `[::]:443` |
| `certificate.thumbprint` | Windows: thumbprint of a certificate in the Personal store of the computer. The gateway's account must be able to read its private key |
| `certificate.certificateFile`, `certificate.keyFile` | Instead of the thumbprint: two PEM files. The first holds the certificate, followed by its intermediates. The second holds the private key, without a password |
| `channel.address` | Same value as for the control program |
| `channel.peerAccount` | Windows only: account of the control program. The gateway refuses a pipe that belongs to another account |

A certificate is read when the program starts: restart the gateway after replacing it.

Outside Windows, the socket is open to the owner and group of the control program only. Put it in a folder that has the same limits.

## Profiles and devices

They are stored in the database. Until the web interface exists, they come from a [file to import](../administration/README.md#import-profiles-and-devices).
