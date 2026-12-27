//===============================================================================================================
// Name        : LogFiles.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Writes the technical log of a program to files.
// Description : One text file a day in a folder chosen by the administrator, in addition to the Windows event log
//               or the console. Shared by the three programs. This is not the audit log.
//===============================================================================================================

using Microsoft.Extensions.Logging;

namespace AegisEST.Channel;

/// <summary>Files that receive the technical log of a program.</summary>
public sealed record LogOptions
{
    /// <summary>Absolute path of an existing folder, on any partition of the server.</summary>
    public required string Folder { get; init; }

    /// <summary>Days during which a file is kept, from 1 to 3650.</summary>
    public int KeptDays { get; init; } = 30;
}

/// <summary>Adds the files to the log of a program.</summary>
public static class LogFiles
{
    /// <summary>Writes the log to files too, if a folder is configured.</summary>
    /// <param name="builder">Log of the program.</param>
    /// <param name="options">Folder, or <see langword="null"/>.</param>
    /// <param name="program">Name of the program, with which its files begin.</param>
    public static ILoggingBuilder AddFiles(this ILoggingBuilder builder, LogOptions? options, string program) =>
        options is null ? builder : builder.AddProvider(new LogFileProvider(options, program, TimeProvider.System));
}
