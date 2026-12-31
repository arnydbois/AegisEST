# Interoperability

> The first tests used an independent EST server and a disposable authority, not AegisEST. They show what these devices can do. They do not show that a device is compatible with AegisEST.

## Goal

Check how real EST clients behave before settling the implementation choices. The first target vendors are Cisco, Allied Telesis, Aruba and Axis.

Vendor documentation is used to prepare a test. It is not proof.

## Go/no-go criterion

Development of the gateway starts only if **at least two vendors renew an ECDSA P-384 certificate over EST** during the tests.

## Test conditions

- A disposable lab authority, unrelated to any production authority.
- An isolated network and fictitious names.
- The model and software version recorded for each device.

## What to check

| Item | Question |
|---|---|
| Enrollment | Does the device obtain a first certificate over EST? |
| P-384 key | Does it generate the key and CSR with the expected curve? |
| Identity | Are the requested subject and SANs correct? |
| Renewal | Does `/simplereenroll` succeed with a new key? |
| Trigger | Is renewal autonomous, or does it have to be orchestrated? |
| Errors | How does the device react to a refusal or a pending response? |
| TLS | Which versions and which channel binding does it use? |

## Results

| Vendor | Model | Version | P-384 enrollment | P-384 renewal | Trigger |
|---|---|---|---|---|---|
| Allied Telesis | IE340 | AlliedWare Plus 5.5.6-2.1 | Yes | Yes, with the same key | Autonomous when the root signs directly, by command when a subordinate authority signs |
| Cisco | Catalyst 9200L | IOS XE 17.15.06 | Yes | Yes, with a new key | Autonomous, at the percentage of validity set on the switch |

These results date from December 24 and 25, 2026, with a root that signed directly. The trials with a subordinate authority date from December 29 to 31, 2026. With these two vendors, the criterion is met.

The commands are in the guides for [Allied Telesis](../tested-devices/network/allied-telesis.md) and [Cisco](../tested-devices/network/cisco.md).

### Behavior to know

These observations guide the interoperability tests. They do not change what the standard requires.

| Observation | Vendor | Consequence for AegisEST |
|---|---|---|
| Sends an RSA request, then a P-384 one, with the same code | Allied Telesis | A request refused by policy does not consume the code |
| Tries each key three times after a refusal | Allied Telesis | Limits slow requests down and do not lock the device |
| Only the first of the three attempts counts: the next two always received a 400, probably because the request is not sent again in full | Allied Telesis | After a temporary failure, repeat the command |
| Reports `unable to get local issuer certificate` when a subordinate authority signs, installs the certificate, but never renews it by itself | Allied Telesis | Renew by command when AegisEST reports it as late. Adding the subordinate authority to the response did not help, so the response still holds only the issued certificate, as RFC 7030 requires |
| Treats a pending response (202) as a failure | Allied Telesis | Approve the device before opening enrollment, or repeat the command |
| Keeps the same key when it renews | Allied Telesis | Needs the key reuse option of the profile. A new key needs a new enrollment |
| Can add its host name and serial number to the subject | Cisco | The inventory must contain the subject exactly as the device sends it |
| Factory certificate not usable over TLS 1.3 | Cisco | The first enrollment used a certificate imported by hand. An enrollment code has not been tested with this vendor |
| Renewal attempted once while the server was stopped, with no later attempt seen | Cisco | AegisEST finds late renewals [from dates](../architecture/est-flows.md#renewal-timing), without waiting for an attempt |

## Target RFCs

| RFC | Subject |
|---|---|
| [RFC 7030](https://www.rfc-editor.org/info/rfc7030) | EST protocol |
| [RFC 8951](https://www.rfc-editor.org/info/rfc8951) | EST clarifications |
| [RFC 8996](https://www.rfc-editor.org/info/rfc8996) | Deprecation of TLS 1.0 and TLS 1.1 |
| [RFC 9266](https://www.rfc-editor.org/info/rfc9266) | Channel bindings for TLS 1.3 |
| [RFC 9908](https://www.rfc-editor.org/info/rfc9908) | Clarification of the EST CSR attributes |

The [conformance matrix](../architecture/est-conformance.md) links each applicable requirement to its design and to a planned automated test.
