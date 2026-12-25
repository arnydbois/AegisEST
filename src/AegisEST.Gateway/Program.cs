using AegisEST.Channel;
using AegisEST.Gateway;
using Microsoft.AspNetCore.Builder;

try
{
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
