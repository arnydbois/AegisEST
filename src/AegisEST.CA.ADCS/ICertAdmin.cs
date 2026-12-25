using System.Runtime.InteropServices;

namespace AegisEST.CA.ADCS;

/// <summary>
/// COM interface of the administration component of AD CS (certadm.h). Only the first methods are declared: AegisEST has
/// no use for the others, which approve requests for example.
/// </summary>
[ComImport, Guid("34DF6950-7FB6-11D0-8817-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertAdmin
{
    [PreserveSig]
    int IsValidCertificate(
        [MarshalAs(UnmanagedType.BStr)] string config,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber,
        out int disposition);

    [PreserveSig]
    int GetRevocationReason(out int reason);

    [PreserveSig]
    int RevokeCertificate(
        [MarshalAs(UnmanagedType.BStr)] string config,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber,
        int reason,
        double date);
}
