# AegisEST.Storage

Database of the control process, in one SQLite file, through EF Core.

Available: the data used by enrollment and renewal, versioned migrations preceded by a backup, and online backups. The audit log can only be added to, except for the recorded removal of its oldest events. `InventoryEditor` changes profiles and devices, for the API and the command. Not yet: revocation operations and CRLs. See the [data model](../../docs/architecture/data-model.md).

To change the tables, edit `Rows.cs` or `StorageContext.cs`, then create a migration from this folder:

```
dotnet tool install dotnet-ef --version 10.0.16 --tool-path <folder>
<folder>/dotnet-ef migrations add <Name> -o Migrations
```

A migration that has been released is never edited. SQLite rebuilds a table for some changes, which drops its triggers: such a migration must create them again.
