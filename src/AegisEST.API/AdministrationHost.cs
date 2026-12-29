//===============================================================================================================
// Name        : AdministrationHost.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Builds the administration API and the server that answers for it.
// Description : - Opens an HTTPS port apart from the one of the devices, for operators, administrators and
//                 programs.
//               - Identity: client certificate known by its fingerprint, Windows account with Kerberos, or session
//                 opened with the name and the password of a Windows account.
//               - Protection against the pages of other sites, and answers that no cache keeps.
//               - Also publishes the OpenAPI description and the files of the web interface.
//===============================================================================================================

using System.Net;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Security;
using AegisEST.Storage;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.OpenApi;

namespace AegisEST.API;

/// <summary>Builds the administration API and the web interface.</summary>
public static partial class AdministrationHost
{
    /// <summary>
    /// Header required to change anything. A page of another site cannot make a browser send it, so it cannot act with
    /// the Windows session or the certificate of an operator.
    /// </summary>
    internal const string RequestHeader = "AegisEST-Request";

    /// <summary>Value of this header in the requests of the web interface.</summary>
    private const string WebValue = "web";

    /// <summary>
    /// First part of every address. A new version of the API would have another one, next to this one.
    /// </summary>
    private const string Root = "/api/v1";

    /// <summary>Name of the scheme that chooses between a certificate and a Windows account.</summary>
    private const string AnyIdentity = "AegisEST";

    /// <summary>Prepares the API without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="store">Database.</param>
    /// <param name="enrollments">Decisions.</param>
    /// <param name="monitor">What the program knows of the authority.</param>
    /// <param name="clock">Clock.</param>
    /// <param name="logs">Log of the program.</param>
    /// <param name="webFolder">Folder of the web interface. Without it, there is only the API.</param>
    /// <param name="records">Records of the authority. Without them, no certificate can be linked.</param>
    /// <param name="accounts">Check of the passwords. Without it, the domain checks them if an account has a role.</param>
    /// <param name="services">Services of the server. Without it, no service is shown.</param>
    /// <param name="settings">Settings of the control program. Without it, they are not shown.</param>
    /// <exception cref="InvalidDataException">An option is not valid.</exception>
    public static WebApplication Build(
        AdministrationOptions options, SqliteStore store, EnrollmentService enrollments, AuthorityMonitor monitor,
        TimeProvider clock, ILoggerFactory logs, string? webFolder = null,
        IAuthorityReader? records = null, IDomainAccounts? accounts = null, IServiceManager? services = null,
        IProgramSettings? settings = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logs);

        // "192.0.2.1" alone would be accepted with the port 0, which means any free port: the port must be written.
        if (!IPEndPoint.TryParse(options.Listen, out var endpoint)
            || !options.Listen.EndsWith($":{endpoint.Port}", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The listening address of the API must be an IP address and a port.");
        }

        var clients = new KnownClients(options.Clients);
        var web = WebInterface.Find(webFolder);
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { WebRootPath = web?.Root });

        // Only the configuration file of AegisEST counts, and the program that contains the API decides when it stops.
        builder.Configuration.Sources.Clear();
        builder.Services.AddSingleton(logs).AddSingleton(clock).AddSingleton(clients)
            .AddSingleton<IHostLifetime, NoLifetime>();
        var sessions = new Sessions(clock);
        builder.Services.AddSingleton(sessions);
        var domain = AddIdentification(builder.Services, options, clients);

        // By default, an address requires one of the roles. What is open to everyone must say so.
        builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(
            new AuthorizationPolicyBuilder().RequireRole(Enum.GetNames<Role>()).Build());

        // Strict reading: an unknown, missing or null value is a mistake of the caller, never a silent default.
        builder.Services.ConfigureHttpJsonOptions(json =>
        {
            json.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            json.SerializerOptions.RespectNullableAnnotations = true;
            json.SerializerOptions.RespectRequiredConstructorParameters = true;
            json.SerializerOptions.NumberHandling = JsonNumberHandling.Strict;
            json.SerializerOptions.Converters.Add(
                new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        });
        AddDescription(builder.Services);
        Listen(builder, endpoint, options, clients);

        var application = builder.Build();
        var logger = logs.CreateLogger(typeof(AdministrationHost).FullName!);

        // The order matters: the answers to errors surround everything, then come the header that protects against
        // other sites, the identity, and the role.
        application.UseExceptionHandler(e => e.Run(c => Problems.FromStatus(c.Response.StatusCode).ExecuteAsync(c)));
        application.UseStatusCodePages(p => DescribeAsync(p.HttpContext, logger));
        application.Use(CheckAsync);
        application.UseRouting();
        application.UseAuthentication();
        application.UseAuthorization();
        application.MapOpenApi($"{Root}/openapi.json");

        // The operations share one group, so that they share one prefix and the same possible errors.
        var api = application.MapGroup(Root);
        new Operations(store, enrollments, monitor, records, clock, logs.CreateLogger<Operations>()).Map(api);
        new ServiceOperations(store, services, clock, logs.CreateLogger<ServiceOperations>()).Map(api);
        new MaintenanceOperations(store, clock).Map(api);
        new SettingsOperations(store, settings, clock).Map(api);
        new SessionOperations(
            sessions, new(clock), accounts ?? domain, kerberos: domain is not null, logs.CreateLogger<SessionOperations>()).Map(api);
        web?.Map(application);
        return application;
    }

    /// <summary>
    /// Sets up the ways to be known: a certificate and a session, everywhere, and a Windows account, on Windows only.
    /// </summary>
    /// <returns>Check of the passwords, if Windows accounts have a role.</returns>
    private static IDomainAccounts? AddIdentification(IServiceCollection services, AdministrationOptions options, KnownClients clients)
    {
        var authentication = services.AddAuthentication(AnyIdentity)
            .AddScheme<AuthenticationSchemeOptions, CertificateIdentification>(CertificateIdentification.Name, null)
            .AddScheme<AuthenticationSchemeOptions, SessionIdentification>(SessionIdentification.Name, null);
        IDomainAccounts? domain = null;
        var windows = options.Roles.Any(r => r.Value.Count > 0);
        if (windows)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidDataException("Windows accounts can only use the API on Windows.");
            }

            authentication.AddNegotiate();
            var roles = new WindowsRoles(options.Roles);
            services.AddSingleton<IClaimsTransformation>(roles);
            domain = new KerberosAccounts(roles);
        }
        else if (!clients.Any)
        {
            throw new InvalidDataException("Nobody could use the API: give roles to Windows accounts or to clients.");
        }

        // A known certificate comes first, then a session. Without them, a program is asked for a Windows account, if
        // any has a role. The web interface is not: its browser would ask for a password in a window of its own.
        authentication.AddPolicyScheme(AnyIdentity, null, policy => policy.ForwardDefaultSelector = context =>
            clients.Find(context, context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow()) is not null
                ? CertificateIdentification.Name
                : !windows || context.Request.Headers[RequestHeader] == WebValue
                    || context.RequestServices.GetRequiredService<Sessions>().Find(context) is not null
                    ? SessionIdentification.Name
                    : NegotiateDefaults.AuthenticationScheme);
        return domain;
    }

    /// <summary>Opens the HTTPS port of the API, apart from the one of the devices.</summary>
    private static void Listen(
        WebApplicationBuilder builder, IPEndPoint endpoint, AdministrationOptions options, KnownClients clients)
    {
        var (certificate, intermediates) = options.Certificate.Load();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            // Nothing tells which server answers, and one caller cannot use up the memory or the connections.
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 64 * 1024;
            kestrel.Limits.MaxConcurrentConnections = 200;
            var connections = new ConnectionsPerAddress(50);
            kestrel.Listen(endpoint, listener =>
            {
                // Before the handshake: the clients above the limit cost nothing more.
                listener.Use(next => connection =>
                    connections.RunAsync(((IPEndPoint)connection.RemoteEndPoint!).Address, () => next(connection)));

                // Windows accounts cannot be identified over HTTP/2.
                listener.Protocols = HttpProtocols.Http1;
                listener.UseHttps(https =>
                {
                    https.ServerCertificate = certificate;
                    https.ServerCertificateChain = intermediates;
                    https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

                    // A browser may ask its user to choose a certificate: do not ask for nothing.
                    https.ClientCertificateMode =
                        clients.Any ? ClientCertificateMode.AllowCertificate : ClientCertificateMode.NoCertificate;

                    // DANGER: any certificate passes the handshake, which only proves possession of its key. It is an
                    // identity only if KnownClients finds it.
                    https.ClientCertificateValidation = (_, _, _) => true;
                });
            });
        });
    }

    /// <summary>Completes the OpenAPI description with what the code of the operations does not say.</summary>
    private static void AddDescription(IServiceCollection services) => services.AddOpenApi("v1", description =>
    {
        description.AddDocumentTransformer((document, _, _) =>
        {
            document.Info = new() { Title = "AegisEST administration API", Version = "v1" };

            // The address of this server is not part of the description.
            document.Servers = [];
            return Task.CompletedTask;
        });

        // The word that designates each problem is an extension of the standard format (RFC 9457).
        description.AddSchemaTransformer((schema, context, _) =>
        {
            if (context.JsonTypeInfo.Type == typeof(ProblemDetails))
            {
                (schema.Properties ??= new Dictionary<string, IOpenApiSchema>())["code"] = new OpenApiSchema
                {
                    Type = JsonSchemaType.String,
                    Description = "What went wrong, as a word that never changes, such as unknown-device.",
                };
            }

            return Task.CompletedTask;
        });
        description.AddOperationTransformer((operation, context, _) =>
        {
            // The header is checked for all the operations at once, so that no operation declares it.
            if (context.Description.HttpMethod != HttpMethods.Get)
            {
                (operation.Parameters ??= []).Add(new OpenApiParameter
                {
                    Name = RequestHeader,
                    In = ParameterLocation.Header,
                    Required = true,
                    Description = "Any value. Shows that the request does not come from a page of another site.",
                    Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                });
            }

            // The state is read as a text, for a clear error. The description still lists the accepted values.
            if (operation.Parameters?.FirstOrDefault(p => p.Name == "state")?.Schema is OpenApiSchema state)
            {
                state.Enum = [.. Enum.GetValues<DeviceState>().Select(s => JsonValue.Create(Operations.Write(s)))];
            }

            return Task.CompletedTask;
        });
    });

    /// <summary>Protects every answer, and refuses the changes that a page of another site could ask for.</summary>
    private static async Task CheckAsync(HttpContext context, RequestDelegate next)
    {
        // The answers of the API contain names and states: no browser or proxy may keep them.
        if (context.Request.Path.StartsWithSegments(Root))
        {
            context.Response.Headers.CacheControl = "no-store";
        }

        context.Response.Headers.XContentTypeOptions = "nosniff";
        WebInterface.Protect(context.Response.Headers);
        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method)
            && !context.Request.Headers.ContainsKey(RequestHeader))
        {
            await Problems.HeaderMissing.ExecuteAsync(context).ConfigureAwait(false);
            return;
        }

        await next(context).ConfigureAwait(false);
    }

    /// <summary>Gives a content to the errors that have none, and records who was refused.</summary>
    private static Task DescribeAsync(HttpContext context, ILogger logger)
    {
        var status = context.Response.StatusCode;
        if (status == StatusCodes.Status403Forbidden)
        {
            LogRefused(
                logger, context.User.Identity?.Name, context.Connection.RemoteIpAddress, context.Request.Method,
                (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText);
            if (context.User.HasClaim(c => c.Type == Callers.KerberosRequired))
            {
                return Problems.KerberosRequired.ExecuteAsync(context);
            }
        }

        return Problems.FromStatus(status).ExecuteAsync(context);
    }

    [LoggerMessage(EventId = 141, Level = LogLevel.Warning,
        Message = "{Name}, from {Address}, does not have the role for {Method} {Operation}")]
    private static partial void LogRefused(
        ILogger logger, string? name, IPAddress? address, string method, string? operation);

    /// <summary>Leaves Ctrl+C and the stop of the service to the program that contains the API.</summary>
    private sealed class NoLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
