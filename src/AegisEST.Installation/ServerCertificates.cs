//===============================================================================================================
// Name        : ServerCertificates.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Certificates of this server that can be shown over HTTPS.
// Description : Those of the Personal store of the computer that have a private key and are made for a server.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Installation;

/// <summary>A certificate to choose.</summary>
/// <param name="Thumbprint">Thumbprint, which the configuration holds.</param>
/// <param name="Subject">Name of its owner.</param>
/// <param name="Issuer">Name of the authority.</param>
/// <param name="End">End of its validity.</param>
/// <param name="Names">DNS names that it is valid for.</param>
public sealed record ServerCertificate(string Thumbprint, string Subject, string Issuer, DateTimeOffset End, IReadOnlyList<string> Names);

/// <summary>Reads the store of the computer.</summary>
public static class ServerCertificates
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string AnyUsage = "2.5.29.37.0";

    /// <summary>Lists the certificates that a server can show now, the latest first.</summary>
    public static IReadOnlyList<ServerCertificate> List()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return
        [
            .. store.Certificates
                .Where(c => c.HasPrivateKey && IsForServer(c) && c.NotBefore <= DateTime.Now && DateTime.Now < c.NotAfter)
                .Select(Describe)
                .OrderByDescending(c => c.End),
        ];
    }

    /// <summary>Checks a certificate of the store.</summary>
    /// <param name="thumbprint">Thumbprint.</param>
    /// <param name="name">DNS name that it must cover. Empty if any name is accepted.</param>
    /// <param name="now">Current date.</param>
    internal static Finding Check(string thumbprint, string name, DateTimeOffset now)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false).FirstOrDefault() is { } found
            ? Check(found, name, now)
            : new(FindingLevel.Error, "MissingCertificate", thumbprint);
    }

    /// <summary>Checks the dates, the usage and the name of a certificate.</summary>
    internal static Finding Check(X509Certificate2 certificate, string name, DateTimeOffset now)
    {
        var subject = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        return !certificate.HasPrivateKey ? new(FindingLevel.Error, "KeylessCertificate", subject)
            : now < certificate.NotBefore || now >= certificate.NotAfter ? new(FindingLevel.Warning, "ExpiredCertificate", subject)
            : !IsForServer(certificate) ? new(FindingLevel.Warning, "ClientCertificate", subject)
            : name.Length > 0 && !certificate.MatchesHostname(name) ? new(FindingLevel.Warning, "OtherCertificate", subject, name)
            : new(FindingLevel.Good, "GoodCertificate", subject, certificate.NotAfter);
    }

    /// <summary>Gives what an administrator needs to choose a certificate.</summary>
    internal static ServerCertificate Describe(X509Certificate2 certificate) => new(
        certificate.Thumbprint,
        certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false),
        certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
        certificate.NotAfter,
        [.. certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames())]);

    /// <summary>Whether the usages allow a server. Without any, everything is allowed.</summary>
    private static bool IsForServer(X509Certificate2 certificate)
    {
        var usages = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>()).Select(o => o.Value).ToList();
        return usages.Count == 0 || usages.Contains(ServerAuthentication) || usages.Contains(AnyUsage);
    }
}
