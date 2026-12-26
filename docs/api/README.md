# Administration API

The control program can serve an HTTPS API to operators, to other programs, and later to the web interface, which will have no other access. It is off until it is [configured](../configuration/README.md#administration-api).

[`openapi.json`](openapi.json) describes every operation. Client generators can read it. A test checks that it matches the program, which also serves it at `/api/v1/openapi.json`.

| Operation | Role |
|---|---|
| Read devices, certificates, late renewals, unknown certificates and the audit log | Any |
| Open an enrollment, ban, reinstate, disable or enable a device | Operator |

Profiles and new devices still come from a [file to import](../administration/README.md#import-profiles-and-devices).

## Rules

- Every request that changes something needs the header `AegisEST-Request`, with any value. A page of another website cannot make a browser send it, so it cannot use the session of an operator.
- An error is a JSON object (RFC 9457) with a `code` that never changes, such as `unknown-device` or `wrong-state`. Rely on the code, not on the title.
- Dates are in UTC. Lists have a `limit` of 100 by default and 500 at most. Continue the list of devices with `after` and the last name, and the audit log with `before` and the last number.
- An enrollment code appears once, in the answer that creates it.
- The version is in the address. New fields and values can appear in version 1: a client must ignore those that it does not know.

## Example

```
curl --cert client.pem --key client.key -H "AegisEST-Request: 1" --json '{"reason":"stolen"}' https://est.example.com:8444/api/v1/devices/sw-lab-01/ban
```
