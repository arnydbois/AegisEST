//===============================================================================================================
// Name        : EstMediaTypes.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Media types of the EST messages.
// Description : Values of the Content-Type header given by RFC 7030.
//===============================================================================================================

namespace AegisEST.Protocol;

/// <summary>Media types of EST messages.</summary>
public static class EstMediaTypes
{
    /// <summary>PKCS #10 request.</summary>
    public const string Pkcs10 = "application/pkcs10";

    /// <summary>List of CA certificates.</summary>
    public const string CaCertificates = "application/pkcs7-mime";

    /// <summary>Response to an enrollment, which contains only certificates.</summary>
    public const string CertsOnly = "application/pkcs7-mime; smime-type=certs-only";

    /// <summary>Request attributes.</summary>
    public const string CsrAttributes = "application/csrattrs";
}
