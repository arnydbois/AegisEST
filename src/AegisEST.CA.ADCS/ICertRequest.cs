//===============================================================================================================
// Name        : ICertRequest.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Declares the request component of AD CS.
// Description : COM interface of Windows, written by hand so that no generated library is needed. The order of
//               the methods is part of the interface.
//===============================================================================================================

using System.Runtime.InteropServices;

namespace AegisEST.CA.ADCS;

/// <summary>COM interface included in Windows to talk to AD CS (certcli.h). The order of the methods matters.</summary>
[ComImport, Guid("014E4840-5523-11D0-8812-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertRequest
{
    /// <summary>Sends a request. The disposition tells what the authority did with it.</summary>
    [PreserveSig]
    int Submit(
        int flags,
        [MarshalAs(UnmanagedType.BStr)] string request,
        [MarshalAs(UnmanagedType.BStr)] string attributes,
        [MarshalAs(UnmanagedType.BStr)] string config,
        out int disposition);

    /// <summary>Asks again for the result of a request.</summary>
    [PreserveSig]
    int RetrievePending(int requestId, [MarshalAs(UnmanagedType.BStr)] string config, out int disposition);

    /// <summary>Gives the reason of the last refusal, as an error code.</summary>
    [PreserveSig]
    int GetLastStatus(out int status);

    /// <summary>Gives the number of the last request.</summary>
    [PreserveSig]
    int GetRequestId(out int requestId);

    /// <summary>Gives the text that goes with the disposition.</summary>
    [PreserveSig]
    int GetDispositionMessage([MarshalAs(UnmanagedType.BStr)] out string? message);

    /// <summary>Not used, but it must be declared: COM finds the methods by their position.</summary>
    [PreserveSig]
    int GetCACertificate(
        int exchangeCertificate,
        [MarshalAs(UnmanagedType.BStr)] string config,
        int flags,
        [MarshalAs(UnmanagedType.BStr)] out string? certificate);

    /// <summary>Gives the certificate of the last request that was issued.</summary>
    [PreserveSig]
    int GetCertificate(int flags, [MarshalAs(UnmanagedType.BStr)] out string? certificate);
}
