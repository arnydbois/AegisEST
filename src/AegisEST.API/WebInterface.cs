//===============================================================================================================
// Name        : WebInterface.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Serves the web interface.
// Description : Gives the published files, the same page for each address of the interface, and the security
//               headers that limit what a browser may load.
//===============================================================================================================

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace AegisEST.API;

/// <summary>
/// Serves the files of the web interface. They are the same for everyone and contain nothing about this installation:
/// they need no identity, so that the interface can explain why the API refuses one.
/// </summary>
internal sealed class WebInterface
{
    /// <summary>
    /// List of the published files, with their fingerprints. Without it, there is no interface to serve.
    /// </summary>
    private const string Manifest = "AegisEST.Web.staticwebassets.endpoints.json";

    /// <summary>
    /// Only this server may give anything to the page: no code written in the page, no other site, no frame. The runtime
    /// of .NET is WebAssembly, which needs a permission of its own.
    /// </summary>
    private const string Policy =
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        + "base-uri 'self'; form-action 'none'; frame-ancestors 'none'";

    /// <summary>Addresses of the pages, which the browser asks for when it reloads one.</summary>
    internal static readonly string[] Pages =
    [
        "/", "/devices", "/device", "/new-device", "/authorization", "/import", "/late", "/unknown", "/authority", "/audit",
        "/profiles", "/profile", "/services", "/settings", "/backup", "/not-found",
    ];

    // Folder of the control program that contains the interface.
    private readonly string _folder;

    private WebInterface(string folder) => _folder = folder;

    /// <summary>Folder of the files that a browser can ask for.</summary>
    public string Root => Path.Combine(_folder, "wwwroot");

    /// <summary>Finds the interface, which is delivered with the control program.</summary>
    public static WebInterface? Find(string? folder) =>
        folder is not null && File.Exists(Path.Combine(folder, Manifest)) ? new(Path.GetFullPath(folder)) : null;

    /// <summary>Serves the files, and the same page for the address of every page.</summary>
    public void Map(WebApplication application)
    {
        application.MapStaticAssets(Path.Combine(_folder, Manifest)).AllowAnonymous();

        // This page names the versions of all the other files: a browser must check it each time.
        var options = new StaticFileOptions
        {
            OnPrepareResponse = page => page.Context.Response.Headers.CacheControl = "no-cache",
        };
        foreach (var page in Pages)
        {
            application.MapFallbackToFile(page, "index.html", options).AllowAnonymous();
        }
    }

    /// <summary>Adds the headers that limit what a browser may do with an answer.</summary>
    public static void Protect(IHeaderDictionary headers)
    {
        headers.ContentSecurityPolicy = Policy;
        headers["Referrer-Policy"] = "no-referrer";
    }
}
