# Administration API

The control program can serve an HTTPS API to operators, to other programs and to the [web interface](../administration/README.md#web-interface), which has no other access. It is off until it is [configured](../configuration/README.md#administration-api).

[`openapi.json`](openapi.json) describes every operation. Client generators can read it. A test checks that it matches the program, which also serves it at `/api/v1/openapi.json`.

| Operation | Role |
|---|---|
| Read profiles, devices, certificates, late renewals, unknown certificates, the state of the authority, of the issuance and of the services, the settings, and the audit log | Any |
| Open an enrollment, ban, reinstate, disable or enable a device, link an unknown certificate to it | Operator |
| Add or import devices, and set what each one may request | Operator |
| Create or change a profile | Administrator |
| Stop the issuance for every device | Operator or administrator |
| Restart a program of AegisEST | Administrator |
| Change the addresses of the CRLs, the syslog server or the retention of the audit log | Administrator |
| Download a backup of the database | Administrator |
| Check and export the audit log | Any |
| Resume the issuance. Refused after a restore while the records of the authority were not read | Administrator |

The settings have the same meaning as in a [file to import](../administration/README.md#import-profiles-and-devices), with these differences:

- The authorities of a profile are sent as PEM text, not as files.
- Saving a profile replaces it, labels included. A label that selects another profile is refused with `label-in-use`. The default profile can change in one request.
- An import has at most 1000 devices. It is complete or does nothing, and never changes the state of an existing device.
- Removing a profile from a device cancels its open codes and stops its renewals. Its certificates stay valid: ban the device to revoke them.

A [setting](../configuration/README.md#settings-changed-from-the-web-interface) is tried before it is saved. If it does not work, the answer is `setting-not-working` and its title gives the reason. The change is used after a restart of the control program.

A profile or a device cannot be deleted, because the history refers to it.

## Rules

- Every request that changes something needs the header `AegisEST-Request`, with any value. A page of another website cannot make a browser send it, so it cannot use the session of an operator.
- The operations under `/session` are made for the web interface, which keeps the session in a cookie. A program does not need them: it connects with a certificate or Kerberos at each request.
- The value `web` of this header is reserved for the web interface: an unknown caller is then refused without being offered Kerberos.
- An error is a JSON object (RFC 9457) with a `code` that never changes, such as `unknown-device` or `wrong-state`. Rely on the code, not on the title.
- Dates are in UTC. Lists have a `limit` of 100 by default and 500 at most. Continue the list of devices with `after` and the last name, and the audit log with `before` and the last number.
- An enrollment code appears once, in the answer that creates it.
- The version is in the address. New fields and values can appear in version 1: a client must ignore those that it does not know.

## Example

```
curl --cert client.pem --key client.key -H "AegisEST-Request: 1" --json '{"reason":"stolen"}' https://est.example.com:8444/api/v1/devices/sw-lab-01/ban
```
