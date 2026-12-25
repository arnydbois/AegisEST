# Administration

Until the web interface exists, the `aegisest` command works directly on the database. Run it on the server, with an account that can write to the database folder. The control program can keep running.

These commands are not recorded in an audit log yet.

## Import profiles and devices

```
aegisest import <database> <file>
```

See [`inventory.json`](../../samples/inventory.json). The import is complete or does nothing. It can be repeated: it replaces the profiles and authorizations named in the file, removes nothing, and never changes the state of an existing device.

| Profile setting | Default | Meaning |
|---|---|---|
| `name` | Required | Name in AegisEST |
| `authorityProfile` | Required | Name of the template on the authority |
| `authorityFiles` | Required | PEM files of the authorities, root included. Paths start from the folder of the imported file |
| `labels` | None | EST labels: `web` gives `/.well-known/est/web/` |
| `default` | `false` | Also used when the device sends no label |
| `extendedKeyUsages` | Server and client authentication | Usages accepted and expected, as object identifiers |
| `maximumValidityDays` | 732 | Longer certificates are not delivered |
| `keyReuse`, `maximumKeyAgeDays` | `Forbidden`, 1461 | With `AllowedUntilAge`, a renewal may keep its key until this age |
| `channelBindingRequired` | `false` | Requires `tls-unique`, therefore TLS 1.2 |

| Setting for each profile of a device | Default | Meaning |
|---|---|---|
| `profile` | Required | Name of the profile |
| `subjects` | Required | Accepted subjects. The order counts: write them as `openssl req -noout -subject` shows them |
| `dnsNames`, `ipAddresses` | None | Alternative names that the request must contain, no more and no less |
| `renewalAllowed` | `true` | Whether the device may renew by itself |

## Open an enrollment

```
aegisest enroll <database> <device> <profile>
```

Shows the user name and the code to enter on the device. The code works once, for 24 hours, and cannot be shown again. Clear the terminal afterwards.

## Find late renewals

```
aegisest late <database>
```

Lists the certificates that have used more than 80 % of their validity without being renewed. It relies on dates only, because a device may stop trying without any sign.

## Back up

```
aegisest backup <database> <file>
```

Copies the database while it is in use. Copying the file itself could give an unusable result.
