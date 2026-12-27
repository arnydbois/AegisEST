# Cisco (IOS XE)

Read [Before you start](../README.md#before-you-start) first.

> **AegisEST needs IOS XE 17.16 or later on this device.** AegisEST accepts a first enrollment only with a code, and Cisco documents the user name and password of EST [from 17.16](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-est-client-supp-pki.html). The test switch, a Catalyst 9200L, had IOS XE 17.15.06, see [Before 17.16](#before-1716).

In the steps below, a command is marked *documented* if it comes from the documentation of Cisco but was not tried. The others were used on this switch, with another EST server than AegisEST.

## 1. Prepare AegisEST

In the inventory, the device has the subject `O=Example, CN=sw-example-01.example.com`. The default profile needs no special setting, because this device creates a new key at each renewal. Then open the enrollment:

```
aegisest enroll <database> sw-example-01 <profile>
```

## 2. Create the key and trust the EST server

```
show clock
configure terminal
ip http secure-server
crypto key generate ec keysize 384 label AEGISEST-KEY
crypto pki trustpoint AEGISEST-ROOT
 enrollment terminal pem
 revocation-check none
 exit
crypto pki authenticate AEGISEST-ROOT
```

Paste the root certificate that signed the HTTPS certificate of the gateway, then enter `quit` on a line of its own. Accept it only if the SHA-1 fingerprint is the expected one.

- `ip http secure-server` (*documented*) is a prerequisite of Cisco for EST. It also opens the web server of the switch: limit who can reach it.
- `revocation-check none` was used in the tests. It means that the switch does not check whether the HTTPS certificate of the gateway is revoked. `revocation-check crl` (*documented*) does, if the switch can reach the CRL.

## 3. Create the profile and the trustpoint

```
crypto pki profile enrollment AEGISEST-PROFILE
 method-est
 enrollment url https://est.example.com:8443
 enrollment http username sw-example-01 password <code shown by aegisest enroll>
 exit
crypto pki trustpoint AEGISEST
 enrollment profile AEGISEST-PROFILE
 subject-name CN=sw-example-01.example.com,O=Example
 serial-number none
 fqdn none
 ip-address none
 fingerprint <SHA-1 of the root, without spaces>
 revocation-check none
 eckeypair AEGISEST-KEY
 hash sha384
 auto-enroll 50 regenerate
 exit
```

| Command | Role |
|---|---|
| `method-est` | Chooses EST. If `?` does not list it in the profile, the device has no EST client |
| `enrollment url` | Address of the gateway, without `/.well-known/est` |
| `enrollment http username` | *Documented*, from 17.16. Name of the device and enrollment code |
| `subject-name` | Written in the reverse order of the inventory: the switch sends `O` first |
| `serial-number none`, `fqdn none`, `ip-address none` | *Documented*. Without them, the switch may add its serial number and host name to the subject, and AegisEST then refuses the request |
| `hash sha384` | Signs the request with SHA-384 |
| `auto-enroll 50 regenerate` | Renews at 50 % of the validity, with a new key. **Without it, the switch never renews** |

In the tests, `auto-enroll` was added after the first enrollment. If the switch starts to enroll by itself, let it finish.

## 4. Enroll

```
crypto pki authenticate AEGISEST
crypto pki enroll AEGISEST
end
```

Answer `no` if the switch proposes to include its serial number or an IP address, and `yes` to `Using EST to request certificate from CA?`.

## 5. Check and save

```
show crypto pki trustpoints AEGISEST status
show crypto pki certificates verbose AEGISEST
show crypto pki timers
write memory
```

The certificate must show `EC Public Key: (384 bit)` and `SHA384 with ECDSA`. The timers must contain a `RENEW AEGISEST` line, with the date of the next renewal.

Do not leave unsaved changes in the configuration. The switch then logs `%PKI-4-NOCONFIGAUTOSAVE` and asks for `write memory`. The tests were made without saving, so check the trustpoint again after the first restart.

## Renewal

The switch renewed by itself at the date shown by its timers. The new certificate had a new P-384 key, as the changed `Subject Key ID` proved.

**If AegisEST is stopped at that moment, do not count on another attempt.** In the test, the switch tried once while the server was stopped. It then showed no further attempt, no `RENEW` timer and no failure message. Look at the [late renewals](../../administration/README.md#find-late-renewals), then renew by hand:

```
configure terminal
crypto pki enroll AEGISEST
```

If the certificate has expired, open a new enrollment and put the new code in the profile first. This recovery was not tested.

## Before 17.16

The EST client of the test switch could only identify itself with a certificate, even for the first enrollment. **AegisEST refuses such an enrollment**, because it accepts only a code. What the tests showed, with another server:

- **The factory certificate (`CISCO_IDEVID_SUDI`) did not work.** Over TLS 1.3, the switch failed to sign with it (`C_Sign failed`). TLS 1.2 was not tried.
- **A first certificate installed by hand worked.** The request was displayed with `crypto pki enroll AEGISEST-ROOT`, signed by the test authority, then installed with `crypto pki import AEGISEST-ROOT certificate`. In the profile, `enrollment credential AEGISEST-ROOT` replaced the user name and code.

Cisco documents that its client supports only TLS 1.2. The test switch nevertheless used TLS 1.3. AegisEST accepts both.

## Problems

| Sign | Cause |
|---|---|
| `Issuing CA authenticated ....... No` after `authenticate` | The switch could not read the authority: network, clock, or root missing in `AEGISEST-ROOT` |
| `Auto-Renewal : Not Enabled` | `auto-enroll` is missing from the trustpoint |
| Refusal with a correct code | Compare the subject in the inventory with the one that the switch announces before it sends the request |

For more detail, use `debug crypto pki transactions` and `debug crypto pki messages` with `terminal monitor`, then `undebug all`. Remove codes, names and addresses before sharing the output.
