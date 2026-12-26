# AegisEST.Web

Web interface, in French and English. It runs in the browser with Blazor WebAssembly and only calls the [API](../../docs/api/README.md): it can do nothing that the API refuses. See [how to use it](../../docs/administration/README.md#web-interface).

- `Texts.resx` and `Texts.fr.resx` contain every text. The API answers with codes, which are translated here.
- `ApiTypes.cs` describes the answers of the API that the interface uses.
- `Include.targets` puts the published interface next to the control program, which serves it.
- The server forbids code and styles written in the pages. Use `app.css`, and SVG attributes for drawings.

Available: dashboard, inventory, operations on devices, late renewals, unknown certificates, audit log and profiles. Not yet: adding devices, changing profiles, state of the authority and its CRL.
