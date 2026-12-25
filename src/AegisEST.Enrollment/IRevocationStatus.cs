using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Enrollment;

/// <summary>Answer given by the last verified CRL.</summary>
public enum RevocationAnswer
{
    /// <summary>There is no usable CRL, for example because the last one has expired.</summary>
    Unknown,

    /// <summary>The certificate is not revoked.</summary>
    Good,

    /// <summary>The certificate is revoked.</summary>
    Revoked,
}

/// <summary>Looks up certificates in the last verified CRL. It must answer from memory.</summary>
public interface IRevocationStatus
{
    /// <summary>Looks up a certificate.</summary>
    RevocationAnswer Check(X509Certificate2 certificate);
}
