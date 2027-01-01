# AegisEST.Setup

Windows of the assistants that prepare the domain, and configure the EST server and the CRL publisher, in English and in French. The one of the role installed on the server opens; with both roles, the administrator chooses. Without any role, the one of the domain opens. The work is in [`AegisEST.Installation`](../AegisEST.Installation/README.md).

| Command | Effect |
|---|---|
| `AegisEST.Setup` | Opens the assistant in the language of Windows |
| `AegisEST.Setup --domain` | Opens the assistant that prepares the domain. `--language` can follow |
| `AegisEST.Setup --language fr-FR` | Opens it in another language, as the MSI does |
| `AegisEST.Setup --unattended <settings> --report <file>` | Works [without a window](../../docs/installation/unattended.md), for a deployment tool |
| `AegisEST.Setup --pictures <folder>` | Draws each page in both languages with sample values, checks that the window gives the same values back, and changes nothing. For the tests and the documentation |
