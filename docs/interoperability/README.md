# Interoperability

> No test has been published yet. No device should be considered compatible on the basis of this document.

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
| No published result | | | | | |

## Target RFCs

| RFC | Subject |
|---|---|
| [RFC 7030](https://www.rfc-editor.org/info/rfc7030) | EST protocol |
| [RFC 8951](https://www.rfc-editor.org/info/rfc8951) | EST clarifications |
| [RFC 8996](https://www.rfc-editor.org/info/rfc8996) | Deprecation of TLS 1.0 and TLS 1.1 |
| [RFC 9266](https://www.rfc-editor.org/info/rfc9266) | Channel bindings for TLS 1.3 |
| [RFC 9908](https://www.rfc-editor.org/info/rfc9908) | Clarification of the EST CSR attributes |

The [conformance matrix](../architecture/est-conformance.md) links each applicable requirement to its design and to a planned automated test.
