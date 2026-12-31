# Tested devices

Commands and procedure for each device on which EST was tried.

> The IE340 was tested **with AegisEST** on December 29, 2026: enrollment, renewal by command, then ban until its certificates were in the CRL. Its renewal without a command was then tried until December 31, and failed. Everything else was tested with another EST server and a disposable authority, on December 24 and 25, 2026. For the Cisco switch, the steps that concern AegisEST come from its design.

## Network

| Vendor | Model | Version | First enrollment with a code | Automatic renewal | Guide |
|---|---|---|---|---|---|
| Allied Telesis | IE340 | AlliedWare Plus 5.5.6-2.1 | Tested | Tested, with the same key. Only by command when a subordinate authority signs | [Allied Telesis](network/allied-telesis.md) |
| Cisco | Catalyst 9200L | IOS XE 17.15.06 | **Not tested**: needs release 17.16 or later | Tested, with a new key | [Cisco](network/cisco.md) |

The [interoperability page](../interoperability/README.md) gives the test method and the results.

## Before you start

Whatever the device:

1. **Clock.** Set the time and synchronize it with NTP. Both devices were behind during the tests, and one refused its new certificate because it was "not yet valid".
2. **Network.** The device opens the connection. Allow TCP from the device to the address and port of the gateway.
3. **Address.** The name or IP address written on the device must be in the HTTPS certificate of the gateway. With a name, the device needs a DNS server.
4. **Root certificate.** Have in PEM form the root of the authority that signed the HTTPS certificate of the gateway, and the root of the authority that signs the device certificates. This is often the same one. If both are the same as in the profile, the **Profiles** page of the web interface gives the root to copy, with its SHA-1 fingerprint, which both vendors display. Otherwise, read the fingerprint from a copy you trust:

   ```
   openssl x509 -in root.pem -noout -fingerprint -sha1
   ```

5. **Profile.** Use the default profile of AegisEST (`"default": true`). The devices were tested with an address that has no path: they add `/.well-known/est` themselves. An address with a label has not been tried.
6. **Device.** [Import it](../administration/README.md#import-profiles-and-devices) with the exact subject that it will send, then [open its enrollment](../administration/README.md#open-an-enrollment) just before the commands. The code works once, for 24 hours.

The examples use `sw-example-01`, `est.example.com:8443` and the organization `Example`. Replace them, as well as each `<value>`. Try the procedure on one lab device first: these commands add a trusted authority.

## After the enrollment

- `aegisest status <database> <device>` shows the certificate on the server.
- `aegisest late <database>` lists the certificates that have used more than 80 % of their validity. Look at it regularly: a device may stop trying without any message.
- EST only installs the certificate. Its use by the web server of the device or by 802.1X is a separate setting, which has not been tested.

## Not tested yet

- The Cisco switch with AegisEST.
- An authority chain with an intermediate on the Cisco switch. Check which certificate it displays before accepting its fingerprint.
- A restart of the device between two renewals.
- Renewal of a certificate that lasts more than about one hour.
