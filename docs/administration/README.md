# Administration

## Web interface

Open the address of the [administration API](../configuration/README.md#administration-api) in a browser, such as `https://est.example.com:8444/`, with the name in the certificate of the server. There is nothing else to install.

The browser must be recent: Edge or Chrome 97 at least, or a current version of Firefox. The one delivered with Windows Server may be older: update it, or use the browser of a workstation. The page says so if the browser is too old.

The interface is in French or English, as the browser prefers. The top of each page changes the language and the theme. The `?` button opens the manual of the interface at the topic about this page.

| Page | Use |
|---|---|
| Dashboard | Number of devices by state, what needs attention, last events |
| Devices | Search the inventory, add devices one by one or from a file. The page of a device shows its certificates, what it may request and its history |
| Security | Late renewals, [certificates that AegisEST does not know](#find-unknown-certificates), the state of the authority and the [emergency stop](#stop-the-issuance) |
| Administration | Audit log, profiles, [settings](../configuration/README.md#settings-changed-from-the-web-interface), state and restart of the services, backup |

An operator can open an enrollment, ban, reinstate, disable or enable a device from its page, and change what it may request. An administrator can create and change profiles, and change some settings. Both can [stop the issuance](#stop-the-issuance).

The file of an import is the same as [for the command](#import-profiles-and-devices), but only its devices are read.

### State of the authority

This page shows, since the control program started:

- **CRLs**: whether each configured CRL could be read and verified, and until when it is valid. *Not refreshed* means that the last attempt failed, but that the last verified CRL is still in use. *Unavailable* means that there is none: AegisEST refuses the renewals that depend on it. For a *Delta CRL*, renewals continue with the complete CRL, but a recent revocation may be missed.
- **Records of the authority**: date of the last comparison, and why it has failed since.
- **Unfinished revocations**: certificates to revoke, with the last error of the authority, and those that AegisEST has not seen in a CRL yet.

The dashboard reports what must be corrected. A revocation that only waits for the next CRL is normal and is not reported.

## The `aegisest` command

The command works directly on the database. Run it on the server, with an account that can write to the database folder. The control program can keep running.

Each change is recorded in the [audit log](#read-the-audit-log), with the account that ran the command. A command that fails changes nothing and is not recorded. Reading and backing up are not recorded either.

## Import profiles and devices

```
aegisest import <database> <file>
```

See [`inventory.json`](../../samples/inventory.json). The import is complete or does nothing. It can be repeated: it replaces the profiles and authorizations named in the file, removes nothing, and never changes the state of an existing device.

Names of profiles and devices have at most 128 characters, without colon or slash.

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
| `dnsDomains` | None: no limit | Domains below which the DNS names must be, and the common names that contain a dot. `example.com` accepts `sw1.example.com`, but not `example.com`. IP addresses are not limited. The profile is refused if a device already has a name outside |
| `channelBindingRequired` | `false` | Requires `tls-unique`, therefore TLS 1.2 |

| Setting for each profile of a device | Default | Meaning |
|---|---|---|
| `profile` | Required | Name of the profile |
| `subjects` | Required | Accepted subjects. The order counts: write them as `openssl req -noout -subject` shows them |
| `dnsNames`, `ipAddresses` | None | Alternative names that the request may contain. It can contain fewer, but no other. Wildcards are refused |
| `renewalAllowed` | `true` | Whether the device may renew by itself |

## Open an enrollment

```
aegisest enroll <database> <device> <profile>
```

Shows the user name and the code to enter on the device. The code works once, for 24 hours, and cannot be shown again. Clear the terminal afterwards. The commands to enter on Cisco and Allied Telesis switches are in [Tested devices](../tested-devices/README.md).

## Ban a device

```
aegisest ban <database> <device> <reason>
aegisest status <database> <device>
aegisest reinstate <database> <device>
```

AegisEST refuses a banned device at once, even if the authority is stopped, and cancels its open codes. The control program then asks the authority to revoke each unexpired certificate of the device. After a failure, it tries again after 1, 2, 4 minutes and so on, up to every hour, also after a restart. It never gives up before the certificate expires.

`status` shows how far each certificate is:

| Status | Meaning |
|---|---|
| `NOT REVOKED` | Still to be done, with the number of attempts and the last error |
| `revoked, not seen in a CRL yet` | The authority has confirmed. Other systems may still accept the certificate |
| `revoked, seen in the CRL` | A CRL read and verified by AegisEST contains the certificate |

What a ban does not do:

- It does not disconnect the device from the network. A certificate may be accepted until each system reads the next CRL. Close the port or disable the account as well.
- It does not publish the CRL by itself. The [CRL publisher](../configuration/README.md#crl-publisher) does it within a minute. Without this program, AegisEST waits for the next publication by the authority.
- It does not revoke certificates obtained without AegisEST, unless someone [linked them to the device](#find-unknown-certificates). Look for the others in the records of the authority.

`reinstate` lifts the ban. The old certificates stay revoked, so the device needs a new code to enroll.

A certificate that was issued but not delivered, because it did not match the request for example, is revoked in the same way.

## Disable a device for a time

```
aegisest disable <database> <device>
aegisest enable <database> <device>
```

A disabled device can neither enroll nor renew. Its certificates are not revoked.

## Stop the issuance

In an emergency, such as a suspected intrusion on the server, one action refuses every enrollment and renewal:

```
aegisest issuance-stop <database> "suspected intrusion"
aegisest issuance <database>
aegisest issuance-resume <database>
```

The page *Authority and CRL* of the web interface does the same. An operator or an administrator can stop, but only an administrator can resume. The command only needs access to the database, for when the interface is not available.

- Devices receive the HTTP status 503 and are asked to try again 15 minutes later. Their enrollment codes are not used, but they still expire.
- Bans, revocations and the verification of the CRL go on.
- Certificates already issued stay valid. A request that the authority had already received when the stop began is completed.
- The stop survives a restart. A restored database is [always stopped](#restore-a-backup).

After resuming, look at the [late renewals](#find-late-renewals): some devices try only once.

AegisEST does not check here what the gateway does by itself. If the server may be compromised, also stop the service of the gateway and disable its account at the authority.

## Find late renewals

```
aegisest late <database>
```

Lists the certificates that have used more than 80 % of their validity without being renewed. It relies on dates only, because a device may stop trying without any sign.

## Find unknown certificates

```
aegisest unknown <database>
```

Every 10 minutes, the control program compares the records of the authority with its own. It reads the last day, and everything once a day and when it starts. This command lists the unexpired certificates that AegisEST should know but does not:

| Status | Meaning |
|---|---|
| `NOT APPROVED` | Requested with the account of the gateway, or with the identifier of an enrollment, but never approved. **The gateway may be compromised**: stop it, find the cause, and revoke the certificate on the authority |
| `issued elsewhere` | Issued with a template of AegisEST, on the request of another account. The security of this template is probably too open |

A certificate leaves the list within a day after the authority has revoked it. AegisEST never revokes it by itself. The first case is also in the audit log.

If the certificate is really that of a device, link it to this device: open **Unknown certificates** in the web interface, then select **Link**. The [API](../api/README.md) does the same with `POST /api/v1/devices/<device>/certificates`. There is no command for it, because only the control program can read the authority.

- A ban of the device then revokes this certificate too. If the device is already banned, the revocation starts at once.
- The certificate leaves the list, and appears on the page of the device as *Linked*.
- The device cannot renew it through AegisEST. Open an enrollment to give it a certificate that it can renew.
- A link cannot be undone. Check the device first: the name in the certificate may have been chosen by anyone.
- A certificate whose key already belongs to another device is refused.

The account of the gateway is the `peerAccount` of the control program. Without this setting, only the identifier is checked.

The same comparison finds the results that were lost, after a network failure for example. If the authority issued the certificate, the device receives it at its next attempt. If the authority never received the request, the device can ask again after 15 minutes.

## Read the audit log

```
aegisest audit <database> [<device>]
aegisest audit-check <database>
aegisest audit-export <database> <file>
```

The *Audit log* page of the web interface does the same.

`audit` shows the last 50 events, for every device or for one. The columns are: number, date, author, action, result, device, profile, serial number, source address, and reason or description.

`audit-check` tells whether an event was changed, moved or removed, and gives the number of events and the last hash. **Keep both somewhere else**: they are the only way to see later that the end of the log was cut, or that the whole log was written again.

If a [syslog server](../configuration/README.md#syslog) is configured, `audit-check` also shows the last event that it received.

`audit-export` writes the whole log to a new file, with one JSON object on each line, and does the same check. See [what is recorded](../security/README.md#audit-log).

### Remove the old events

By default, the log only grows. With [`auditRetentionDays`](../configuration/README.md#retention-of-the-audit-log), or the *Settings* page, the control program removes the events that are too old:

- About once a week, and never before the syslog server has received them, if one is configured.
- The removal is itself an event, `AuditLogShortened`, which holds the number and the hash of the last event removed. `audit-check` can therefore still check the rest, and shows where the log now begins.
- If the log was altered, nothing is removed, so that the evidence remains. The control program then writes the critical error 135.

A removal is final. To keep the old events longer, export the log regularly or use a syslog server. The backups made before a removal still hold the events. The file of the database does not become smaller: the space is used again for the next events.

## Move the data or the logs

For example, to another partition. In PowerShell as an administrator, with the paths of your server:

1. Create the new folder and give it the same rights as the old one, with the `icacls` commands of the [installation guide](../installation/README.md#3-prepare-the-server).
2. Stop both services: `Stop-Service AegisEST.Gateway, AegisEST.Service`.
3. For the data, copy **every** file whose name begins with the name of the database, such as `aegisest.db`, `aegisest.db-wal` and `aegisest.db-shm`: `Copy-Item C:\ProgramData\AegisEST\data\aegisest.db* D:\AegisEST\data`. The last changes can be in the second one.
4. Write the new path in `database`, in `control.json`. For the logs, write it in `logs.folder` of each program. The old log files can stay where they are.
5. Check the copy: `aegisest audit-check D:\AegisEST\data\aegisest.db` must answer "intact".
6. Start the services: `Start-Service AegisEST.Service, AegisEST.Gateway`. Look at a device with `aegisest status`, with the new path, then remove the old files.

Never let two copies of the database be used: a ban recorded in one would be missing from the other.

## Number of devices

`LoadTests` measured the two programs with 3,000 devices, each with its own address, on Linux with 4 processors. The simulated authority answered in 100 ms, and the clients ran on the same computer.

| Requests at once | Enrollments each second | Renewals each second | Longest answer |
|---|---|---|---|
| 20 | 70 | 59 | 0.9 s |
| 200 | 79 | 57 | 3.9 s |

No request failed. With AD CS, the authority can be slower: this was not measured, nor was Windows.

The gateway accepts 500 connections at once, and 50 from one address. With 1,000 devices at the same moment, it served 500 and closed the other connections. Some devices do not try again by themselves: after a long outage, look at the [late renewals](#find-late-renewals).

## Watch the event log

On Windows, the services write to the Application event log. The number tells what happened:

| Number | Source | Meaning |
|---|---|---|
| 101 | `AegisEST.Service` | No CRL address is configured: every renewal will be refused |
| 102, 104 | `AegisEST.Service` | The CRLs, or one of them, cannot be read |
| 103 | `AegisEST.Service` | A CRL was read but is not accepted |
| 111 | `AegisEST.Service` | No authority is configured: certificates cannot be revoked |
| 112 | `AegisEST.Service` | A certificate was revoked |
| 113, 114 | `AegisEST.Service` | One revocation, or all of them, failed. They will be tried again |
| 121 | `AegisEST.Service` | The records of the authority cannot be read. It will be tried again |
| 122 | `AegisEST.Service` | **AegisEST did not approve a certificate requested as if by the gateway** |
| 123 | `AegisEST.Service` | Certificates were issued with a template of AegisEST for other accounts |
| 124 | `AegisEST.Service` | The database was restored: nothing is issued for now. See [Restore a backup](#restore-a-backup) |
| 125 | `AegisEST.Service` | The records of the authority were read after the restore. An administrator can resume the issuance |
| 131 | `AegisEST.Service` | The audit log cannot be sent to the syslog server. The events are kept. Repeated every hour |
| 132 | `AegisEST.Service` | The syslog server receives the audit log again |
| 133 | `AegisEST.Service` | **The audit log was altered since it was sent to the syslog server** |
| 134 | `AegisEST.Service` | The old events of the audit log were removed |
| 135 | `AegisEST.Service` | **The audit log was altered: the old events are kept as evidence.** Repeated every hour |
| 136 | `AegisEST.Service` | The old events cannot be removed. It will be tried again |
| 141 | `AegisEST.Service` | A known caller of the API does not have the role for an operation |
| 148 | `AegisEST.Service` | A service did not restart when an administrator asked for it |
| 149 | `AegisEST.Service` | A setting saved in the web interface is used instead of the one of the file. Written at each start |
| 150 | `AegisEST.Service` | A setting saved in the web interface cannot be used: the one of the file is used instead |
| 201, 202 | `AegisEST.Gateway` | The authority did not process a request, or too many are waiting |
| 203 | `AegisEST.Gateway` | The name of a template is not valid |
| 301 | `AegisEST.Gateway` | A request was refused |
| 302 | `AegisEST.Gateway` | A request failed because of an error |
| 401 | `AegisEST.CrlPublisher` | The CRL was published |
| 402 | `AegisEST.CrlPublisher` | The CRL cannot be checked or published |

With [`logs.folder`](../configuration/README.md#folders-and-partitions), the same messages are also written to text files, with the same numbers.

This log helps to find a failure. It does not replace the audit log.

## Back up

```
aegisest backup <database> <file>
```

The *Backup* page of the web interface downloads the same copy. Both copy the database while it is in use. Copying the file itself could give an unusable result.

Keep the backups like the database: they hold the inventory, the audit log and the settings changed from the web interface. Take one regularly, for example each night.

## Restore a backup

What happened since the backup is not in it: a device banned yesterday is authorized again, and the last certificates are unknown. So AegisEST issues nothing until this is checked.

1. Stop the service of the control program. Keep a copy of the current database if there is one: its audit log is evidence.
2. Put the backup in the place of the database, without the files that end with `-wal` and `-shm`. The control account must be able to change it.
3. If the copy was not made by `aegisest backup`, run `aegisest restored <database>`. This is also needed after the restore of a whole virtual machine. **Do it before starting the service**: AegisEST cannot detect these copies.
4. Start the service. AegisEST stops the issuance by itself, then reads all the records of the authority. The page *Authority and CRL* and `aegisest issuance <database>` tell when this is done.
5. Check the [unknown certificates](#find-unknown-certificates). Those issued since the backup appear as `NOT APPROVED`: link each one to its device, or revoke it.
6. Ban again the devices banned since the backup. The syslog server, or the old audit log, gives their names. A certificate that was revoked stays revoked at the authority, but its device could otherwise enroll again.
7. An administrator resumes the issuance, on the page or with `aegisest issuance-resume <database>`.

Bans, revocations and the verification of the CRL work during that time. If the authority no longer exists, `aegisest issuance-resume <database> --without-records` resumes without step 4. The audit log keeps the trace of this choice.

The copy that an update makes before it changes the database, `<database>.<date>.bak`, is a backup like the others. So is a backup that is only opened with `aegisest`: the first command stops the issuance in that copy. Backups made with a version that did not have this function need step 3.
