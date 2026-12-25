# Contributing to AegisEST

Development is starting. The most useful contributions today are device test reports and reviews of the first libraries.

**Code of the EST service is not accepted yet.** It will come after a second vendor has renewed a certificate, as explained in the [roadmap](docs/roadmap.md).

## Building

Install the .NET 10 SDK, then run:

```
dotnet build AegisEST.slnx
dotnet test --solution AegisEST.slnx
```

Warnings are errors. Two tests also use the `openssl` command and are skipped if it is missing.

## Proposing a change

1. Open an issue to discuss any significant change before writing it.
2. Create a branch from `main`.
3. Keep the pull request to a single topic and explain the need.
4. Update the documentation, and the [changelog](CHANGELOG.md) if the change is visible to users.

The maintainer reviews and merges pull requests.

## Language

Everything in this repository is written in English: documentation, code, comments, commit messages and pull requests.

## Data that must never be published

The repository and its history are public. Deleting a file in a later commit does not erase it. Never publish:

- a private key, password, token or enrollment code;
- a certificate, CSR or CRL from a real environment;
- a real host name, IP address, account or inventory;
- a network capture or device configuration that has not been sanitized.

In examples, use the `example.com` or `example.org` domains and the documentation address ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`.

The `.gitignore` file excludes the riskiest formats, but it does not replace reading `git diff --staged` before each commit. Certificates needed by tests must be generated while the tests run.

## Writing rules

- Distinguish between what is planned, what a vendor documents and what a test has proven.
- Never present an item from the [still to be proven](docs/roadmap.md#still-to-be-proven) list as established.
- Give the source, model and software version for any statement about a device.

## Dependencies

Each dependency must be necessary, maintained and compatible with the Apache License 2.0. Add it to [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) in the same pull request.

## License of contributions

Unless explicitly stated otherwise, any contribution submitted to the project is licensed under the [Apache License 2.0](LICENSE), in accordance with its section 5.
