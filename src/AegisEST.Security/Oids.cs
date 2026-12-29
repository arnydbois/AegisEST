//===============================================================================================================
// Name        : Oids.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Object identifiers used by the programs.
// Description : Keys, signatures, request attributes, and extensions of certificates and CRLs.
//===============================================================================================================

namespace AegisEST.Security;

/// <summary>Object identifiers used in certificate requests, certificates and CRLs.</summary>
public static class Oids
{
#pragma warning disable CS1591 // The names are those of the standards.
    public const string CommonName = "2.5.4.3";
    public const string ChallengePassword = "1.2.840.113549.1.9.7";
    public const string ExtensionRequest = "1.2.840.113549.1.9.14";
    public const string ChangeSubjectName = "1.3.6.1.5.5.7.7.36";
    public const string EcPublicKey = "1.2.840.10045.2.1";
    public const string Secp384r1 = "1.3.132.0.34";
    public const string EcdsaWithSha256 = "1.2.840.10045.4.3.2";
    public const string EcdsaWithSha384 = "1.2.840.10045.4.3.3";
    public const string EcdsaWithSha512 = "1.2.840.10045.4.3.4";
    public const string RsaWithSha256 = "1.2.840.113549.1.1.11";
    public const string RsaWithSha512 = "1.2.840.113549.1.1.13";
    public const string RsaWithSha384 = "1.2.840.113549.1.1.12";
    public const string SubjectKeyIdentifier = "2.5.29.14";
    public const string KeyUsage = "2.5.29.15";
    public const string SubjectAlternativeName = "2.5.29.17";
    public const string BasicConstraints = "2.5.29.19";
    public const string CrlNumber = "2.5.29.20";
    public const string CrlReason = "2.5.29.21";
    public const string InvalidityDate = "2.5.29.24";
    public const string DeltaCrlIndicator = "2.5.29.27";
    public const string IssuingDistributionPoint = "2.5.29.28";
    public const string CrlDistributionPoints = "2.5.29.31";
    public const string AuthorityKeyIdentifier = "2.5.29.35";
    public const string ExtendedKeyUsage = "2.5.29.37";
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
#pragma warning restore CS1591
}
