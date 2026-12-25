using System.Runtime.InteropServices;

namespace AegisEST.CA.ADCS;

/// <summary>COM interface included in Windows to talk to AD CS (certcli.h). The order of the methods matters.</summary>
[ComImport, Guid("014E4840-5523-11D0-8812-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertRequest
{
    [PreserveSig]
    int Submit(
        int flags,
        [MarshalAs(UnmanagedType.BStr)] string request,
        [MarshalAs(UnmanagedType.BStr)] string attributes,
        [MarshalAs(UnmanagedType.BStr)] string config,
        out int disposition);

    [PreserveSig]
    int RetrievePending(int requestId, [MarshalAs(UnmanagedType.BStr)] string config, out int disposition);

    [PreserveSig]
    int GetLastStatus(out int status);

    [PreserveSig]
    int GetRequestId(out int requestId);

    [PreserveSig]
    int GetDispositionMessage([MarshalAs(UnmanagedType.BStr)] out string? message);

    [PreserveSig]
    int GetCACertificate(
        int exchangeCertificate,
        [MarshalAs(UnmanagedType.BStr)] string config,
        int flags,
        [MarshalAs(UnmanagedType.BStr)] out string? certificate);

    [PreserveSig]
    int GetCertificate(int flags, [MarshalAs(UnmanagedType.BStr)] out string? certificate);
}
