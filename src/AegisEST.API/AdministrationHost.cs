using System.Net;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using AegisEST.Enrollment;
using AegisEST.Inventory;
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

    private const string Root = "/api/v1";
    private const string AnyIdentity = "AegisEST";

    /// <summary>Prepares the API without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="store">Database.</param>
    /// <param name="enrollments">Decisions.</param>
    /// <param name="monitor">What the program knows of the authority.</param>
    /// <param name="clock">Clock.</param>
    /// <param name="logs">Log of the program.</param>
    /// <param name="webFolder">Folder of the web interface. Without it, there is only the API.</param>
    /// <exception cref="InvalidDataException">An option is not valid.</exception>
    public static WebApplication Build(
        AdministrationOptions options, SqliteStore store, EnrollmentService enrollments, AuthorityMonitor monitor,
        TimeProvider clock, ILoggerFactory logs, string? webFolder = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logs);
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
        AddIdentification(builder.Services, options, clients);
        builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(
            new AuthorizationPolicyBuilder().RequireRole(Enum.GetNames<Role>()).Build());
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
        application.UseExceptionHandler(e => e.Run(c => Problems.FromStatus(c.Response.StatusCode).ExecuteAsync(c)));
        application.UseStatusCodePages(p => DescribeAsync(p.HttpContext, logger));
        application.Use(CheckAsync);
        application.UseRouting();
        application.UseAuthentication();
        application.UseAuthorization();
        application.MapOpenApi($"{Root}/openapi.json");
        new Operations(store, enrollments, monitor, clock).Map(application.MapGroup(Root));
        web?.Map(application);
        return application;
    }

    private static void AddIdentification(IServiceCollection services, AdministrationOptions options, KnownClients clients)
    {
        var authentication = services.AddAuthentication(AnyIdentity)
            .AddScheme<AuthenticationSchemeOptions, CertificateIdentification>(CertificateIdentification.Name, null);
        var windows = options.Roles.Any(r => r.Value.Count > 0);
        if (windows)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidDataException("Windows accounts can only use the API on Windows.");
            }

            authentication.AddNegotiate();
            services.AddSingleton<IClaimsTransformation>(new WindowsRoles(options.Roles));
        }
        else if (!clients.Any)
        {
            throw new InvalidDataException("Nobody could use the API: give roles to Windows accounts or to clients.");
        }

        authentication.AddPolicyScheme(AnyIdentity, null, policy => policy.ForwardDefaultSelector = context =>
            !windows || clients.Find(context, context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow()) is not null
                ? CertificateIdentification.Name
                : NegotiateDefaults.AuthenticationScheme);
    }

    private static void Listen(
        WebApplicationBuilder builder, IPEndPoint endpoint, AdministrationOptions options, KnownClients clients)
    {
        var (certificate, intermediates) = options.Certificate.Load();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 64 * 1024;
            kestrel.Limits.MaxConcurrentConnections = 200;
            kestrel.Listen(endpoint, listener =>
            {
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

    private static void AddDescription(IServiceCollection services) => services.AddOpenApi("v1", description =>
    {
        description.AddDocumentTransformer((document, _, _) =>
        {
            document.Info = new() { Title = "AegisEST administration API", Version = "v1" };

            // The address of this server is not part of the description.
            document.Servers = [];
            return Task.CompletedTask;
        });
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

            if (operation.Parameters?.FirstOrDefault(p => p.Name == "state")?.Schema is OpenApiSchema state)
            {
                state.Enum = [.. Enum.GetValues<DeviceState>().Select(s => JsonValue.Create(Operations.Write(s)))];
            }

            return Task.CompletedTask;
        });
    });

    private static async Task CheckAsync(HttpContext context, RequestDelegate next)
    {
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

    private sealed class NoLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
