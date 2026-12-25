namespace AegisEST.Protocol;

/// <summary>Media types of EST messages.</summary>
public static class EstMediaTypes
{
    /// <summary>PKCS #10 request.</summary>
    public const string Pkcs10 = "application/pkcs10";

    /// <summary>Response that contains only certificates.</summary>
    public const string CertsOnly = "application/pkcs7-mime; smime-type=certs-only";

    /// <summary>Request attributes.</summary>
    public const string CsrAttributes = "application/csrattrs";
}
