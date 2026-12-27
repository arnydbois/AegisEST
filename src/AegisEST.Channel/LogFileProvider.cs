//===============================================================================================================
// Name        : LogFileProvider.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Writes the messages of a program to one text file a day.
// Description : Removes the old files, limits the size of a file, and never stops the program when the disk fails.
//===============================================================================================================

using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;

namespace AegisEST.Channel;

/// <summary>Writes the technical log of a program to files. .NET has nothing for this.</summary>
internal sealed class LogFileProvider : ILoggerProvider
{
    private const string DateFormat = "yyyy-MM-dd";
    private const string Extension = ".log";

    private readonly Lock _turn = new();
    private readonly LogOptions _options;
    private readonly string _program;
    private readonly TimeProvider _clock;

    private DateOnly _day;
    private bool _full;
    private int _lost;

    /// <summary>Checks the options, and removes the files that are already too old.</summary>
    /// <param name="options">Folder and duration.</param>
    /// <param name="program">Name of the program, with which its files begin.</param>
    /// <param name="clock">Clock.</param>
    /// <exception cref="InvalidDataException">An option is not valid.</exception>
    /// <exception cref="DirectoryNotFoundException">The folder does not exist.</exception>
    public LogFileProvider(LogOptions options, string program, TimeProvider clock)
    {
        if (!Path.IsPathFullyQualified(options.Folder))
        {
            throw new InvalidDataException($"The path of the log folder, {options.Folder}, must be absolute.");
        }

        if (options.KeptDays is < 1 or > 3650)
        {
            throw new InvalidDataException("The log files can be kept from 1 to 3650 days.");
        }

        // The folder is not created: it would have the rights of its parent, which may let anyone read or write.
        if (!Directory.Exists(options.Folder))
        {
            throw new DirectoryNotFoundException($"The log folder {options.Folder} does not exist.");
        }

        (_options, _program, _clock) = (options, program, clock);
        _day = DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime);
        RemoveOldFiles();

        // A missing right is found now, and stops the program. Later, nobody would see that nothing is written.
        Open().Dispose();
    }

    /// <summary>
    /// Largest size of a file, in bytes. Anyone who reaches the gateway can make it write: the messages that follow are
    /// not written, so that the partition does not fill up.
    /// </summary>
    public long LargestFile { get; init; } = 100 * 1024 * 1024;

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new Writer(this, categoryName);

    /// <summary>Does nothing: no file stays open between two messages.</summary>
    public void Dispose()
    {
    }

    /// <summary>Writes a message. A failure is not an exception: a full disk must not stop the program.</summary>
    private void Write(LogLevel level, int number, string source, string message, Exception? error)
    {
        lock (_turn)
        {
            var now = _clock.GetUtcNow();
            try
            {
                var today = DateOnly.FromDateTime(now.UtcDateTime);
                if (today != _day)
                {
                    (_day, _full) = (today, false);
                    RemoveOldFiles();
                }

                if (!_full)
                {
                    Append(now, Format(now, level, number, source, message, error));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                _lost++;
            }
        }
    }

    /// <summary>Adds a text to the file of the day, or a last line that says that the file is full.</summary>
    private void Append(DateTimeOffset now, string text)
    {
        using var file = Open();
        if (_lost > 0)
        {
            text = Format(now, LogLevel.Warning, 0, _program, $"{_lost} messages could not be written here.", null) + text;
        }

        var bytes = Encoding.UTF8.GetBytes(text);
        _full = file.Length + bytes.Length > LargestFile;
        if (_full)
        {
            bytes = Encoding.UTF8.GetBytes(Format(
                now, LogLevel.Warning, 0, _program, "This file is full. Nothing more is written until tomorrow.", null));
        }

        file.Write(bytes);
        _lost = 0;
    }

    /// <summary>Removes the files of this program, and no other, that are older than the chosen duration.</summary>
    private void RemoveOldFiles()
    {
        foreach (var path in Directory.EnumerateFiles(_options.Folder, $"{_program}-*{Extension}"))
        {
            var name = Path.GetFileName(path);
            if (name.Length == _program.Length + 1 + DateFormat.Length + Extension.Length
                && DateOnly.TryParseExact(
                    name.AsSpan(_program.Length + 1, DateFormat.Length), DateFormat, CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var day)
                && day.DayNumber < _day.DayNumber - _options.KeptDays)
            {
                try
                {
                    File.Delete(path);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // Somebody is reading it, for example. It is tried again tomorrow.
                }
            }
        }
    }

    /// <summary>
    /// Opens the file of the day, for one message: the administrator can move or remove it while the program runs.
    /// </summary>
    private FileStream Open()
    {
        var day = _day.ToString(DateFormat, CultureInfo.InvariantCulture);
        return new(
            Path.Combine(_options.Folder, $"{_program}-{day}{Extension}"), FileMode.Append, FileAccess.Write,
            FileShare.ReadWrite | FileShare.Delete);
    }

    /// <summary>Writes a message on one line, followed by the details of the error, indented.</summary>
    private static string Format(
        DateTimeOffset at, LogLevel level, int number, string source, string message, Exception? error)
    {
        var text = new StringBuilder();
        text.Append(at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture))
            .Append(CultureInfo.InvariantCulture, $" {level} {number} {source}: ").Append(Clean(message)).Append('\n');
        foreach (var line in error?.ToString().Split('\n') ?? [])
        {
            text.Append("    ").Append(Clean(line.TrimEnd('\r'))).Append('\n');
        }

        return text.ToString();
    }

    /// <summary>A text from a client must not be able to imitate another message, or to control a terminal.</summary>
    private static string Clean(string text) =>
        string.Concat(text.Select(c => char.IsControl(c) || c is '\u2028' or '\u2029' ? ' ' : c));

    /// <summary>Receives the messages of one part of the program.</summary>
    private sealed class Writer(LogFileProvider files, string source) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            files.Write(logLevel, eventId.Id, source, formatter(state, exception), exception);
    }
}
