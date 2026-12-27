//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Starts the web interface in the browser.
// Description : The program runs in WebAssembly. It only knows the API of the server that gave the page.
//===============================================================================================================

using AegisEST.Web;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;

var builder = WebAssemblyHostBuilder.CreateDefault(args);

// App replaces the text shown while loading, and HeadOutlet lets each page set its title.
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");
builder.Services.AddLocalization();
builder.Services.AddScoped<Translations>();

// The API is on the server that gave this page: the security policy of the page allows no other one.
builder.Services.AddScoped(_ => new Api(new HttpClient
{
    BaseAddress = new Uri(new Uri(builder.HostEnvironment.BaseAddress), "api/v1/"),
}));
await builder.Build().RunAsync();
