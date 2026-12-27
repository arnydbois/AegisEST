//===============================================================================================================
// Name        : LocalTransport.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Local connection between the gateway and the control program.
// Description : - Named pipe on Windows, Unix socket elsewhere: nothing is reachable from the network.
//               - Only the account of the other program may connect.
//               - The gateway also checks who owns the pipe, since codes go through it.
//===============================================================================================================

using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Channel;

/// <summary>Where the two processes meet, and who may be there.</summary>
public sealed record ChannelOptions
{
    /// <summary>Name of the pipe on Windows, path of the socket on other systems.</summary>
    public required string Address { get; init; }

    /// <summary>
    /// Windows account of the other process, such as <c>DOMAIN\account$</c>. Without it, both processes must run
    /// under the same account.
    /// </summary>
    public string? PeerAccount { get; init; }
}

/// <summary>
/// Connects the two processes of one server: a named pipe on Windows, a Unix socket elsewhere. No network port is
/// opened.
/// </summary>
public static class LocalTransport
{
    /// <summary>
    /// Longest message, in bytes: far above a request or a certificate, but not enough to fill the memory.
    /// </summary>
    internal const int MaximumMessageSize = 256 * 1024;

    /// <summary>
    /// Starts the preparation of a program. Only the configuration file of AegisEST counts: a file or a variable read by
    /// ASP.NET Core could otherwise add a listener.
    /// </summary>
    public static WebApplicationBuilder CreateBuilder(string serviceName, LogOptions? logs = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Logging.AddFiles(logs, serviceName);
        builder.Services.AddWindowsService(s => s.ServiceName = serviceName);
        return builder;
    }

    /// <summary>Makes the control process answer on the channel, and nowhere else.</summary>
    public static void AddDecisionsServer(this WebApplicationBuilder builder, ChannelOptions options)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(options);
        builder.Services.AddGrpc(grpc => grpc.MaxReceiveMessageSize = MaximumMessageSize);
        if (OperatingSystem.IsWindows())
        {
            builder.WebHost.UseNamedPipes(pipes =>
            {
                if (OperatingSystem.IsWindows())
                {
                    Protect(pipes, options);
                }
            });
            builder.WebHost.ConfigureKestrel(k => k.ListenNamedPipe(options.Address, UseHttp2));
        }
        else
        {
            RemoveUnusedSocket(options.Address);
            builder.WebHost.ConfigureKestrel(k => k.ListenUnixSocket(options.Address, UseHttp2));
        }
    }

    /// <summary>
    /// Limits the socket to its owner and group, once the program has started. Its folder should have the same limits.
    /// Windows does not need this: the pipe is created with its access list.
    /// </summary>
    public static void ProtectSocket(ChannelOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                options.Address,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        }
    }

    /// <summary>Maps the messages of the channel.</summary>
    public static void MapDecisions(this IEndpointRouteBuilder routes) => routes.MapGrpcService<DecisionsServer>();

    /// <summary>Opens the connection of the gateway to the control process.</summary>
    internal static async Task<Stream> ConnectAsync(ChannelOptions options, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsWindows())
        {
            return await ConnectPipeAsync(options, cancellationToken).ConfigureAwait(false);
        }

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(options.Address), cancellationToken)
                .ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Removes the socket left by a program that was killed. The system does not do it, and would refuse a new one.
    /// </summary>
    private static void RemoveUnusedSocket(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists)
        {
            return;
        }

        // DANGER: a mistake in the configuration must never delete a real file.
        if (file.Length > 0)
        {
            throw new IOException($"{path} is a file, not the socket of a stopped service.");
        }

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            // If nobody answers, the socket is a leftover. Otherwise, another service is running and keeps it.
            socket.Connect(new UnixDomainSocketEndPoint(path));
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
        {
            file.Delete();
            return;
        }

        throw new IOException($"Another service already answers on {path}.");
    }

    /// <summary>The messages use gRPC, which needs HTTP/2.</summary>
    private static void UseHttp2(ListenOptions listener) => listener.Protocols = HttpProtocols.Http2;

    /// <summary>Chooses which accounts may open the pipe.</summary>
    [SupportedOSPlatform("windows")]
    private static void Protect(
        Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes.NamedPipeTransportOptions pipes, ChannelOptions options)
    {
        // Without another account, both programs have the same one, and Windows checks it.
        if (options.PeerAccount is null)
        {
            pipes.CurrentUserOnly = true;
            return;
        }

        using var current = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        security.SetOwner(current.User!);

        // Nobody may connect from another computer.
        security.AddAccessRule(new(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl,
            AccessControlType.Deny));
        security.AddAccessRule(new(current.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new(
            Resolve(options.PeerAccount), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        pipes.CurrentUserOnly = false;
        pipes.PipeSecurity = security;
    }

    /// <summary>Opens the pipe, and checks who created it.</summary>
    [SupportedOSPlatform("windows")]
    private static async Task<Stream> ConnectPipeAsync(ChannelOptions options, CancellationToken cancellationToken)
    {
        // Enrollment codes go through this pipe. Another program could create it first, so its owner is checked.
        var flags = PipeOptions.Asynchronous | PipeOptions.WriteThrough
            | (options.PeerAccount is null ? PipeOptions.CurrentUserOnly : PipeOptions.None);
        var pipe = new NamedPipeClientStream(
            ".", options.Address, PipeDirection.InOut, flags, TokenImpersonationLevel.Anonymous);
        try
        {
            await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
            if (options.PeerAccount is { } account
                && !Resolve(account).Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
            {
                throw new UnauthorizedAccessException("The pipe does not belong to the control process.");
            }

            return pipe;
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Turns the name of an account into its identifier.</summary>
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier Resolve(string account)
    {
        try
        {
            return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException e)
        {
            throw new InvalidDataException($"The account {account} does not exist.", e);
        }
    }
}
