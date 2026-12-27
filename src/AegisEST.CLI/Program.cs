//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the program "aegisest".
// Description : Passes the arguments to Commands. The exit code is 0 for a success, 1 for a failure and 2 for
//               wrong arguments.
// Usage       : aegisest <command> <database> [...], and without a command for the whole list.
//===============================================================================================================

// The console is given as an argument, so that the tests can read what a command writes.
return await AegisEST.CLI.Commands.RunAsync(args, Console.Out, Console.Error);
