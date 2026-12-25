using AegisEST.Channel;
using AegisEST.Gateway;

try
{
    var options = ConfigurationFile.Read<GatewayOptions>(ConfigurationFile.FindPath(args, "gateway.json"));
    options.Certificate.Load().Certificate.Dispose();

    // The adapter for AD CS is not written yet. Without an authority, the gateway has nothing to offer.
    throw new InvalidOperationException("The configuration is valid, but this version has no authority adapter.");
}
catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException)
{
    await Console.Error.WriteLineAsync($"The gateway cannot start. {e.Message}");
    return 1;
}
