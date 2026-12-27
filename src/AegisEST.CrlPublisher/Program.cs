//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the CRL publisher.
// Description : Reads publisher.json, then runs as a Windows service or in a console.
// Usage       : AegisEST.CrlPublisher [--config <file>]
//===============================================================================================================

using AegisEST.Channel;
using AegisEST.CrlPublisher;
using Microsoft.Extensions.Hosting;

try
{
    // An unreadable configuration is reported in one line, with the exit code 1, so that the service does not start.
    var options = ConfigurationFile.Read<PublisherOptions>(ConfigurationFile.FindPath(args, "publisher.json"));
    using var host = PublisherHost.Build(options);
    await host.RunAsync();
    return 0;
}
catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException)
{
    await Console.Error.WriteLineAsync($"The CRL publisher cannot start. {e.Message}");
    return 1;
}
