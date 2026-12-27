//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the control program.
// Description : Reads control.json, then runs as a Windows service or in a console.
// Usage       : AegisEST.Service [--config <file>]
//===============================================================================================================

using System.Data.Common;
using AegisEST.Channel;
using AegisEST.Service;
using Microsoft.AspNetCore.Builder;

try
{
    // An unreadable configuration is reported in one line, with the exit code 1, so that the service does not start.
    var options = ConfigurationFile.Read<ControlOptions>(ConfigurationFile.FindPath(args, "control.json"));
    await using var application = ControlHost.Build(options);
    await application.RunAsync();
    return 0;
}
catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException
    or DbException)
{
    await Console.Error.WriteLineAsync($"The control process cannot start. {e.Message}");
    return 1;
}
