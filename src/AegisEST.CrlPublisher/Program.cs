using AegisEST.Channel;
using AegisEST.CrlPublisher;
using Microsoft.Extensions.Hosting;

try
{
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
