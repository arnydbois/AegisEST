//===============================================================================================================
// Name        : ICertAdmin.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Declares the administration component of AD CS.
// Description : COM interface of Windows, written by hand so that no generated library is needed. The order of
//               the methods is part of the interface.
//===============================================================================================================

using System.Runtime.InteropServices;

namespace AegisEST.CA.ADCS;

/// <summary>
/// COM interface of the administration component of AD CS (certadm.h). Only the first methods are declared: AegisEST has
/// no use for the others, which approve requests for example.
/// </summary>
[ComImport, Guid("34DF6950-7FB6-11D0-8817-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertAdmin
{
    /// <summary>Not used, but it must be declared: COM finds the methods by their position.</summary>
    [PreserveSig]
    int IsValidCertificate(
        [MarshalAs(UnmanagedType.BStr)] string config,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber,
        out int disposition);

    /// <summary>Not used, for the same reason.</summary>
    [PreserveSig]
    int GetRevocationReason(out int reason);

    /// <summary>Revokes a certificate. The result is an error code of Windows, negative in case of failure.</summary>
    [PreserveSig]
    int RevokeCertificate(
        [MarshalAs(UnmanagedType.BStr)] string config,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber,
        int reason,
        double date);
}
