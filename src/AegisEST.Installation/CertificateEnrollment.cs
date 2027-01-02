//===============================================================================================================
// Name        : CertificateEnrollment.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Requests the HTTPS certificate of this server.
// Description : - Works under the account of the administrator who opened the assistant. AegisEST itself never gets the
//                 right to enroll with a template of servers.
//               - The private key is created in the computer and cannot be exported.
//               - After a refusal, nothing stays on the server.
//===============================================================================================================

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Installation;

/// <summary>Template for a server, with the key that it wants.</summary>
/// <param name="Name">Name in the directory.</param>
/// <param name="Title">Name shown in the consoles of Windows.</param>
/// <param name="Algorithm"><c>ECDSA</c> or <c>RSA</c>.</param>
/// <param name="Size">Size of the key, in bits.</param>
public sealed record ServerTemplate(string Name, string Title, string Algorithm, int Size);

/// <summary>Requests certificates from AD CS for this computer.</summary>
public static class CertificateEnrollment
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string AnyUsage = "2.5.29.37.0";

    /// <summary>Smallest RSA key that is still advised after 2030.</summary>
    private const int SmallestRsa = 3072;

    /// <summary>Class of the request component of Windows (CertRequest).</summary>
    private const string RequestClass = "98AFF3F0-5524-11D0-8812-00A0C903B83C";

    // Constants of certcli.h: the format of the text, the kind of request, and what the authority did with it.
    private const int Base64 = 0x1;
    private const int Pkcs10 = 0x100;
    private const int Issued = 3;
    private const int UnderSubmission = 5;

    /// <summary>Checks the name of a certificate.</summary>
    /// <returns>What is wrong, or <see langword="null"/>.</returns>
    public static Problem? Check(string name) => Rules.HostName().IsMatch(name) ? null : new("CertificateName", "BadHostName", name);

    /// <summary>Requests a certificate, and puts it with its key in the store of the computer.</summary>
    /// <param name="authority">Authority, as <c>server\name of the authority</c>.</param>
    /// <param name="template">Template to use.</param>
    /// <param name="name">DNS name of the certificate.</param>
    /// <returns>Thumbprint of the certificate.</returns>
    /// <exception cref="InvalidDataException">No certificate was obtained. The message says why.</exception>
    [SupportedOSPlatform("windows")]
    public static string Request(string authority, ServerTemplate template, string name)
    {
        ArgumentNullException.ThrowIfNull(template);
        try
        {
            using var created = CreateKey(template);
            var kept = false;
            try
            {
                using AsymmetricAlgorithm key = template.Algorithm == "RSA" ? new RSACng(created) : new ECDsaCng(created);
                using var certificate = X509CertificateLoader.LoadCertificate(Submit(authority, template.Name, Write(key, name)));
                using var complete = key is RSA rsa ? certificate.CopyWithPrivateKey(rsa) : certificate.CopyWithPrivateKey((ECDsa)key);
                using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                store.Add(complete);
                kept = true;
                return complete.Thumbprint;
            }
            finally
            {
                if (!kept)
                {
                    created.Delete();
                }
            }
        }
        catch (Exception e) when (e is CryptographicException or COMException or UnauthorizedAccessException or IOException or ArgumentException)
        {
            throw new InvalidDataException(e.Message, e);
        }
    }

    /// <summary>Writes the request. The name is also the common name, which older software still reads.</summary>
    internal static byte[] Write(AsymmetricAlgorithm key, string name)
    {
        // The directory of names limits the common name to 64 characters. The alternative name has no such limit.
        var subject = new X500DistinguishedName(name.Length <= 64 ? $"CN={name}" : "");
        var request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build(critical: name.Length > 64));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new(ServerAuthentication)], critical: false));
        return request.CreateSigningRequest();
    }

    /// <summary>Reads a template, or gives <see langword="null"/> if it cannot give a certificate to a server at once.</summary>
    /// <param name="name">Name in the directory.</param>
    /// <param name="title">Name shown by Windows.</param>
    /// <param name="usages">Usages of its certificates.</param>
    /// <param name="nameFlags">Attribute <c>msPKI-Certificate-Name-Flag</c>.</param>
    /// <param name="enrollmentFlags">Attribute <c>msPKI-Enrollment-Flag</c>.</param>
    /// <param name="signatures">Number of signatures that a request needs.</param>
    /// <param name="keySize">Smallest key.</param>
    /// <param name="policies">Attribute <c>msPKI-RA-Application-Policies</c>, which holds the algorithm of recent templates.</param>
    internal static ServerTemplate? Read(
        string name, string title, IReadOnlyCollection<string> usages, int nameFlags, int enrollmentFlags, int signatures, int keySize,
        string policies)
    {
        // Flags of MS-CRTD: the request gives the name, and a manager of the authority must approve each request.
        const int suppliesSubject = 0x1;
        const int pendsRequests = 0x2;
        if ((usages.Count > 0 && !usages.Contains(ServerAuthentication) && !usages.Contains(AnyUsage))
            || (nameFlags & suppliesSubject) == 0 || (enrollmentFlags & pendsRequests) != 0 || signatures > 0)
        {
            return null;
        }

        // Name, type and value, one after the other, all separated by the same sign.
        var parts = policies.Split('`');
        var index = Array.IndexOf(parts, "msPKI-Asymmetric-Algorithm");
        return (index >= 0 && index + 2 < parts.Length ? parts[index + 2] : "RSA") switch
        {
            "RSA" => new(name, title, "RSA", Math.Max(keySize, SmallestRsa)),
            "ECDSA_P256" or "ECDH_P256" => new(name, title, "ECDSA", 256),
            "ECDSA_P384" or "ECDH_P384" => new(name, title, "ECDSA", 384),
            "ECDSA_P521" or "ECDH_P521" => new(name, title, "ECDSA", 521),
            _ => null,
        };
    }

    [SupportedOSPlatform("windows")]
    private static CngKey CreateKey(ServerTemplate template)
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
        };
        if (template.Algorithm == "RSA")
        {
            parameters.Parameters.Add(new("Length", BitConverter.GetBytes(template.Size), CngPropertyOptions.None));
        }

        var algorithm = (template.Algorithm, template.Size) switch
        {
            ("RSA", _) => CngAlgorithm.Rsa,
            (_, 256) => CngAlgorithm.ECDsaP256,
            (_, 384) => CngAlgorithm.ECDsaP384,
            _ => CngAlgorithm.ECDsaP521,
        };
        return CngKey.Create(algorithm, $"AegisEST-{Guid.NewGuid()}", parameters);
    }

    /// <summary>Sends a request to the authority.</summary>
    /// <returns>The certificate.</returns>
    [SupportedOSPlatform("windows")]
    private static byte[] Submit(string authority, string template, byte[] request)
    {
        // Late binding, as in the publisher. DANGER: a mistyped name is only seen when it runs. A test on a real
        // authority covers each call.
        dynamic com = Activator.CreateInstance(Type.GetTypeFromCLSID(new(RequestClass))!)!;
        try
        {
            int disposition = com.Submit(Base64 | Pkcs10, Convert.ToBase64String(request), $"CertificateTemplate:{template}", authority);
            return disposition switch
            {
                Issued => Convert.FromBase64String((string)com.GetCertificate(Base64)),
                UnderSubmission => throw new InvalidDataException(Texts.Get("Error.PendingCertificate", (int)com.GetRequestId())),
                _ => throw new InvalidDataException(Texts.Get(
                    "Error.RefusedCertificate", ((string)com.GetDispositionMessage()).Trim(),
                    // The pointer -1 means: ignore the error details left on this thread by an earlier call.
                    Marshal.GetExceptionForHR((int)com.GetLastStatus(), new IntPtr(-1))?.Message ?? "")),
            };
        }
        finally
        {
            Marshal.FinalReleaseComObject(com);
        }
    }
}
