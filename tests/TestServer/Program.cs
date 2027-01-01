//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the test server.
// Description : Reads the options, starts the server, then runs the commands of the standard input until it closes.
//               The standard output only holds one line of JSON when the server is ready, then the answers, so that
//               a test can read them. The log goes to the standard error.
// Usage       : AegisEST.TestServer <new folder> [--port <n>] [--repeat-window <s>] [--retry <s>] [--per-day <n>]
//===============================================================================================================

using System.Globalization;
using AegisEST.Enrollment;
using AegisEST.TestServer;

// The programs write their log on the console. What follows keeps it away from the answers.
var output = Console.Out;
Console.SetOut(Console.Error);
try
{
    var (folder, port, settings) = ReadArguments(args);
    await using var server = await LabServer.StartAsync(folder, port, settings);
    await output.WriteLineAsync(server.Describe());
    await output.FlushAsync();

    // The end of the input stops the server: it never outlives the test that started it.
    while (await Console.In.ReadLineAsync() is { } line)
    {
        var code = await server.RunAsync(line, output);
        await output.WriteLineAsync($"= {code}");
        await output.FlushAsync();
    }

    return 0;
}
catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
{
    await Console.Error.WriteLineAsync(e.Message);
    return 1;
}

// Reads the folder, then pairs of an option and a whole number.
static (string Folder, int Port, EnrollmentSettings Settings) ReadArguments(string[] arguments)
{
    const string Usage =
        "Usage: AegisEST.TestServer <new folder> [--port <n>] [--repeat-window <s>] [--retry <s>] [--per-day <n>]";
    if (arguments.Length % 2 == 0 || arguments[0].StartsWith('-'))
    {
        throw new InvalidDataException(Usage);
    }

    var port = 0;
    var settings = new EnrollmentSettings();
    foreach (var option in arguments.Skip(1).Chunk(2))
    {
        if (!int.TryParse(option[1], NumberStyles.None, CultureInfo.InvariantCulture, out var number))
        {
            throw new InvalidDataException(Usage);
        }

        var time = TimeSpan.FromSeconds(number);
        switch (option[0])
        {
            case "--port" when number <= ushort.MaxValue:
                port = number;
                break;
            case "--repeat-window":
                settings = settings with { RepeatWindow = time };
                break;
            case "--retry":
                settings = settings with { PendingRetry = time, BusyRetry = time, StoppedRetry = time };
                break;
            case "--per-day":
                settings = settings with { CertificatesPerDay = number };
                break;
            default:
                throw new InvalidDataException(Usage);
        }
    }

    return (arguments[0], port, settings);
}
