//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the gateway.
// Description : Reads gateway.json, then runs as a Windows service or in a console.
// Usage       : AegisEST.Gateway [--config <file>]
//===============================================================================================================

using AegisEST.Channel;
using AegisEST.Gateway;
using Microsoft.AspNetCore.Builder;

try
{
    // An unreadable configuration is reported in one line, with the exit code 1, so that the service does not start.
    var options = ConfigurationFile.Read<GatewayOptions>(ConfigurationFile.FindPath(args, "gateway.json"));
    await using var application = GatewayHost.Build(options);
    await application.RunAsync();
    return 0;
}
catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException)
{
    await Console.Error.WriteLineAsync($"The gateway cannot start. {e.Message}");
    return 1;
}
