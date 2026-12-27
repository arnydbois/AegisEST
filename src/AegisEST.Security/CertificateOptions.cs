//===============================================================================================================
// Name        : CertificateOptions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Finds a certificate of the program and its key.
// Description : In the store of Windows by its thumbprint, or in two PEM files.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Security;

/// <summary>Where to find a certificate of this program: in the Windows store, or in two PEM files.</summary>
public sealed record CertificateOptions
{
    /// <summary>SHA-1 thumbprint, as Windows shows it, of a certificate in the Personal store of the computer.</summary>
    public string? Thumbprint { get; init; }

    /// <summary>PEM file with the certificate, followed by its intermediates.</summary>
    public string? CertificateFile { get; init; }

    /// <summary>PEM file with the private key. Only the account of the program should be able to read it.</summary>
    public string? KeyFile { get; init; }

    /// <summary>Loads the certificate and its intermediates.</summary>
    /// <exception cref="InvalidDataException">The certificate cannot be used.</exception>
    public (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) Load()
    {
        // One of the two ways, never a mix: it would not be clear which certificate is used.
        var found = (Thumbprint, CertificateFile, KeyFile) switch
        {
            ({ } thumbprint, null, null) => LoadFromStore(thumbprint),
            (null, { } certificate, { } key) => LoadFromFiles(certificate, key),
            _ => throw new InvalidDataException(
                "A certificate needs either a thumbprint, or a certificate file and a key file."),
        };
        if (!found.Certificate.HasPrivateKey)
        {
            throw new InvalidDataException("The private key of the certificate is missing.");
        }

        return found;
    }

    /// <summary>Finds a certificate in the store of the computer.</summary>
    private static (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) LoadFromStore(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

        // Windows shows thumbprints with spaces, and sometimes with an invisible character that is copied with them.
        var normalized = string.Concat(thumbprint.Where(char.IsAsciiHexDigit));
        var certificate = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false)
            .FirstOrDefault()
            ?? throw new InvalidDataException("No certificate in the store has this thumbprint.");

        // Windows adds the intermediates by itself.
        return (certificate, []);
    }

    /// <summary>
    /// Reads a certificate and its key in PEM files. The certificates that follow the first one are its intermediates.
    /// </summary>
    private static (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) LoadFromFiles(string certificateFile, string keyFile)
    {
        try
        {
            var all = new X509Certificate2Collection();
            all.ImportFromPemFile(certificateFile);
            using var certificate = X509Certificate2.CreateFromPemFile(certificateFile, keyFile);
            all.RemoveAt(0);

            // Windows cannot use a key that only exists in memory for TLS.
            return (X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null), all);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new InvalidDataException($"The certificate cannot be read: {e.Message}", e);
        }
    }
}
