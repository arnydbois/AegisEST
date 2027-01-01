# Test server

The real gateway and the real control program of AegisEST, with a simulated authority. It lets the automated tests of an EST client run on Linux and Windows, without AD CS.

It is not for production: its authority signs anything, and its private keys are in plain files. It only listens on `127.0.0.1`, and it is never packaged nor installed.

## Start

```
dotnet run --project tests/TestServer -- <new folder> [options]
```

The folder must not exist. It receives the keys, the certificates and the database, and can be deleted after the test.

| Option | Default | Meaning |
|---|---|---|
| `--port` | Any free port | Port of the EST service |
| `--repeat-window` | 600 | Seconds during which a repeated request receives the same certificate |
| `--retry` | As AegisEST | Seconds announced by `Retry-After` while a request is pending, while the authority does not answer, or while the issuance is stopped |
| `--per-day` | 5 | Certificates for a device and a profile in 24 hours |

When the server is ready, it writes one line of JSON on the standard output:

| Field | Meaning |
|---|---|
| `url` | Address of the server, such as `https://localhost:41234` |
| `label` | EST label. The requests go to `<url>/.well-known/est/<label>/` |
| `root` | File of the root certificate, in PEM. A subordinate authority signs the certificates |
| `device`, `profile` | Device already in the inventory, and its profile |
| `name` | The subject must be `CN=<name>`. The request can also contain this DNS name |

The log goes to the standard error. Read it all the time: a full pipe would block the server.

## Commands

Write one command in each line of the standard input. The answer can have several lines. Its last one is `= 0` for a success, `= 1` for a failure and `= 2` for a wrong command.

| Command | Effect |
|---|---|
| `enroll srv-lab-01 servers` | Opens enrollment. The code is in the line that starts with `Code:` |
| `ban srv-lab-01 <reason>`, `reinstate srv-lab-01` | Bans the device, or lifts the ban |
| `disable srv-lab-01`, `enable srv-lab-01` | Refuses the device for a time |
| `issuance-stop <reason>`, `issuance-resume` | Stops the issuance, or resumes it |
| `import <file>` | Adds devices or profiles. `inventory.json`, in the folder, is an example |
| `status srv-lab-01` | Shows the device and its certificates |
| `answer <answer>` | Chooses what the authority does from now on, see below |
| `delay <seconds>` | Time that the authority takes to answer. A client that stops waiting loses the answer, but the certificate exists |
| `validity <seconds>` | Validity of the next certificates. AegisEST still refuses more than the limit of the profile |
| `requests` | Shows how many requests the authority received. With `delay`, a test can wait for the request to arrive before it stops the client |

Except for the last four, these are the [commands of `aegisest`](../../docs/administration/README.md), without the database.

| Answer | The client receives |
|---|---|
| `issue` | The certificate, also for a request that was pending |
| `pending` | 202 |
| `deny` | 502: the authority refused the request |
| `unavailable` | 503 |
| `withhold` | 500: the authority issued a certificate that AegisEST does not deliver |

The server stops when its standard input closes.

## Limits

- There is no clock to move. To test what happens after the 10 minutes of the repeat window, start the server with a shorter one.
- The server cannot be restarted on the same folder.
- The control program revokes certificates and reads the CRL once a minute. A banned device is refused at once.
