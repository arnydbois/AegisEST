# Integration tests

Exchanges between the modules, the database and a lab authority.

The two programs run together over their real channel, with files and commands such as an administrator would use.

The enrollment and renewal tests of the [unit tests](../Unit/README.md) run again here on a real SQLite database. Other tests check restarts, backups, migrations and the rules that the database enforces by itself.

`AdcsTests` uses a real AD CS authority, changes its settings and stops it. It only runs in the continuous integration, which installs an authority for it on a disposable computer. That authority belongs to no domain, so it covers neither the templates nor the enrollment rights.

`LoadTests` measures many devices at once. It is slow and only runs on request, with the command written at the top of the file.
