# Allied Telesis (AlliedWare Plus)

Read [Before you start](../README.md#before-you-start) first. EST exists from version 5.5.5-2.1, according to the [release note](https://www.alliedtelesis.com/wp-content/uploads/2026/06/555-2-awplus-relnote.pdf). All the commands below were used on an IE340 with AlliedWare Plus 5.5.6-2.1. On December 29, 2026 this switch enrolled with AegisEST and renewed its certificate twice by command, on an enterprise AD CS authority with a root and a subordinate authority. It did **not** renew without a command there, because a subordinate authority signs: see [below](#with-a-subordinate-authority). It did with another EST server, whose root signs directly. Only the names were changed.

## 1. Prepare AegisEST

This device keeps the same key when it renews. The profile must allow it, or every renewal is refused. In the `profiles` of the imported file:

```json
{
  "name": "network",
  "authorityProfile": "ExampleDeviceP384",
  "authorityFiles": ["example-ca.pem"],
  "default": true,
  "keyReuse": "AllowedUntilAge"
}
```

The same key is then accepted for four years, unless `maximumKeyAgeDays` says otherwise.

In the inventory, the device has the subject `O=Example, CN=sw-example-01.example.com` and the DNS name `sw-example-01.example.com`. Then open the enrollment:

```
aegisest enroll <database> sw-example-01 network
```

## 2. Trust the EST server

The switch checks the HTTPS certificate of the server before it reads anything. The fingerprint of the trustpoint is not enough: without this import, the switch answers `SSL peer certificate or SSH remote key was not OK`.

```
enable
show clock
crypto pki import default-system pem
```

Paste the root certificate that signed the HTTPS certificate of the gateway. Accept it only if the fingerprint is the expected one. The whole switch then trusts this authority. `default-system` only takes roots: it refuses a subordinate authority with `Not a valid root certificate`.

## 3. Create the trustpoint

```
configure terminal
crypto pki trustpoint AEGISEST
 enrollment est
 est-url https://est.example.com:8443
 subject-name "/O=Example/CN=sw-example-01.example.com"
 subject-alt-name sw-example-01.example.com
 eckeypair AEGISEST-KEY1 384
 fingerprint <SHA-1 of the root, without spaces>
 est-username sw-example-01
 est-password <code shown by aegisest enroll>
 end
```

| Command | Role |
|---|---|
| `est-url` | Address of the gateway, without `/.well-known/est` |
| `subject-name` | Must be the same as in the inventory |
| `subject-alt-name` | DNS name. It must be in the `dnsNames` of the inventory |
| `eckeypair … 384` | P-384 key, created by the switch at the first enrollment |
| `est-username`, `est-password` | Name of the device and enrollment code |

## 4. Enroll

```
crypto pki authenticate AEGISEST
```

If a subordinate authority signs the certificates, it must be in the trustpoint next to the root. Check with `show crypto pki certificates AEGISEST`, and import it if it is missing. The **Profiles** page of the web interface gives it to copy: it is the authority that is not marked as the root.

```
crypto pki import AEGISEST pem
```

Then enroll:

```
crypto pki enroll AEGISEST
```

The switch always sends **two requests, RSA then P-384**, even if only the P-384 key is configured. AegisEST refuses the RSA request. Three failures followed by a success are therefore the normal result (the HTTP code may differ):

```
Enrollment failed: server responded with HTTP code 400
...
Using ECDSA private key "AEGISEST-KEY1"...
CSR generated.
Requesting certificate signing, attempt #1
The certificate has been validated successfully.
Trustpoint successfully enrolled.
```

### With a subordinate authority

The switch displays an error although the certificate is installed, even when the subordinate authority is in the trustpoint, and also with a new trustpoint and a new key:

```
Using ECDSA private key "AEGISEST-KEY1"...
CSR generated.
Requesting certificate signing, attempt #1
% Error: certificate validation failed: unable to get local issuer certificate.
Requesting certificate signing, attempt #2
Enrollment failed: server responded with HTTP code 400
```

Do not open another enrollment because of this message. Check the trustpoint as below, and look for the certificate on the page of the device in AegisEST. In the test, the switch then renewed twice with a certificate received this way. The answer of AegisEST only holds the issued certificate, as RFC 7030 requires (section 4.2.3): the switch has to find the subordinate authority by itself.

**The switch then never renews by itself.** It logs `Command [crypto pki enroll AEGISEST] failed`, and lets the certificate expire without sending any request. This was seen on December 30 and 31, 2026, with certificates of four hours. None of these changes helped:

- the root and the subordinate authority both in the trustpoint;
- the fingerprint of the subordinate authority in the trustpoint, instead of that of the root;
- the subordinate authority added to the answer of the server, in a trial version of AegisEST.

Renew by command, before the end of the certificate:

```
crypto pki enroll AEGISEST
```

No code is needed as long as the current certificate is valid. The same error is displayed, and the new certificate appears on the page of the device. AegisEST reports the certificate as late from 80 % of its validity: with one year, this leaves more than two months. Choose a validity that makes this command rare. Once the certificate has expired, a new code is needed.

## 5. Check

```
show crypto pki trustpoint AEGISEST
```

The line to look for is `Local Server (ECDSA) : Enrolled with this trustpoint.` The RSA line says that it is not enrolled, which is expected.

Do not rely on `show crypto pki certificates AEGISEST`: without an RSA certificate, it showed only the root, although the P-384 certificate was installed.

Then save the configuration with `write`. The tests were made without saving, so check the trustpoint again after the first restart.

## Renewal

When the root signs the certificates directly, there is nothing to configure: the switch renews by itself, with the certificate that it has. The code is not used again. With a subordinate authority, [renew by command](#with-a-subordinate-authority).

| Point | Result |
|---|---|
| Moment | About 7 minutes before the end of a certificate of about one hour. The delay for a longer certificate is unknown, and no command to set it was found |
| Late list | In that test, about 90 % of the validity had passed. AegisEST reports a certificate as late from 80 %, so this switch may appear in the list before it renews |
| By hand | `crypto pki enroll AEGISEST` renews at once |
| After a restart | On some models, the renewal timer did not start again after a restart. The release note lists this as fixed in 5.5.5-2.3 |

### Change the key

Changing `eckeypair` in the same trustpoint fails: the switch can no longer use its P-384 certificate. Put the previous key name back, and create a **second trustpoint** with a new key name and a new code. For AegisEST, this is a new enrollment.

## Problems

| Message | Cause |
|---|---|
| `Timeout was reached` | The connection does not reach the gateway: address, route or firewall |
| `SSL peer certificate or SSH remote key was not OK` | The root is not in `default-system`, or the address is not in the HTTPS certificate |
| `certificate is not yet valid` | The clock of the switch is behind |
| `unable to get local issuer certificate` | A subordinate authority signs the certificates. The certificate is installed, but must be renewed by command, see [above](#with-a-subordinate-authority) |
| `HTTP code 400` at attempts 2 and 3 only | Only the first attempt counts. AegisEST refuses the next two before it checks the identity, probably because the switch does not send its request again in full. Read the code of attempt 1, then enter `crypto pki enroll AEGISEST` again |
| `HTTP code 401` for both keys | Wrong name or code, or expired code |
| `HTTP code 400` for the P-384 key at attempt 1 | The key, the signature or an extension is not accepted by the profile |
| `HTTP code 403` | The subject or DNS name is not the one of the inventory, the device is banned or disabled, or the key may not be used again. The log of the gateway gives the reason |
| `HTTP code 202` | The authority holds the request. The switch gives up: enter `crypto pki enroll AEGISEST` again once it is approved |
| `A libcurl function was given a bad argument` | The key was changed in an enrolled trustpoint, see above |
