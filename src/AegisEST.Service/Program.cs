using System.Data.Common;
using AegisEST.Channel;
using AegisEST.Service;
using Microsoft.AspNetCore.Builder;

try
{
    var options = ConfigurationFile.Read<ControlOptions>(ConfigurationFile.FindPath(args, "control.json"));
    await using var application = ControlHost.Build(options, new NoCrl());
    await application.RunAsync();
    return 0;
}
catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException
    or DbException)
{
    await Console.Error.WriteLineAsync($"The control process cannot start. {e.Message}");
    return 1;
}
