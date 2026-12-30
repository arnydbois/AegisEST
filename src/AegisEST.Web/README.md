# AegisEST.Web

Web interface, in French and English. It runs in the browser with Blazor WebAssembly and only calls the [API](../../docs/api/README.md): it can do nothing that the API refuses. See [how to use it](../../docs/administration/README.md#web-interface).

- `Texts.resx` and `Texts.fr.resx` contain every text. The API answers with codes, which are translated here.
- The server also explains mistakes and describes events in English. `ServerTexts.cs` recognizes these texts with the keys `Server_…`, whose English text must stay the same as in the server. A sentence without a translation makes the tests fail when it explains a mistake or a refused CRL. Any other unknown text is shown in English.
- `ApiTypes.cs` describes the answers of the API that the interface uses.
- `Include.targets` puts the published interface next to the control program, which serves it.
- The server forbids code and styles written in the pages. Use `app.css`, and SVG attributes for drawings.

## Manual

The `?` button opens `wwwroot/manual/en.html` or `fr.html` at the topic about the page shown. `Manual.cs` gives this topic. These files need neither the API nor an identity, so they also help a person who cannot sign in.

- Change both languages together: they must have the same topics, paragraphs and lists. The text is plain HTML, and needs no build tool.
- Each picture has numbers on elements of the interface. `Pictures` in `tests/Web/ManualTests.cs` lists them, in the order of the explanations under the picture. The tests fail if one of them has disappeared.
- To take the pictures again, run these tests with `AEGISEST_WRITE_MANUAL` set to the full path of `src/AegisEST.Web/wwwroot/manual`. If their size changes, correct `width` and `height` in both files.

## Contents

Available: dashboard, inventory, operations on devices, profiles, late renewals, unknown certificates, state of the authority and its CRLs, emergency stop, audit log and manual.
