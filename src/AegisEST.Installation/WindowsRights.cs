//===============================================================================================================
// Name        : WindowsRights.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Rights on the folders, on the files and on the private keys.
// Description : Each folder and each file is closed to every account but the administrators, the system and the program
//               that uses it.
//===============================================================================================================

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace AegisEST.Installation;

/// <summary>Gives the rights that the programs need, and removes the inherited ones.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsRights
{
    private const InheritanceFlags Everything = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    /// <summary>Finds the identifier of an account.</summary>
    /// <exception cref="InvalidDataException">The account does not exist.</exception>
    public static SecurityIdentifier Resolve(string account)
    {
        try
        {
            return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException e)
        {
            throw new InvalidDataException($"The account {account} does not exist.", e);
        }
    }

    /// <summary>Creates a folder, or closes an existing one.</summary>
    /// <param name="path">Folder.</param>
    /// <param name="user">Account of the program that writes in it, if there is one.</param>
    public static void CloseFolder(string path, SecurityIdentifier? user = null)
    {
        var folder = new DirectoryInfo(path);
        for (var part = folder; part is not null; part = part.Parent)
        {
            // Anyone can create a folder in C:\ProgramData: a link prepared there would send the files elsewhere.
            if (part.Exists && part.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new IOException($"{part.FullName} is a link to another folder.");
            }
        }

        var rights = new DirectorySecurity();
        Close(rights);
        foreach (var account in new[] { Administrators, LocalSystem })
        {
            rights.AddAccessRule(new(account, FileSystemRights.FullControl, Everything, PropagationFlags.None, AccessControlType.Allow));
        }

        if (user is not null)
        {
            rights.AddAccessRule(new(user, FileSystemRights.Modify, Everything, PropagationFlags.None, AccessControlType.Allow));
        }

        if (folder.Exists)
        {
            folder.SetAccessControl(rights);
        }
        else
        {
            // Created with its rights, so that nobody can open it in between.
            folder.Create(rights);
        }
    }

    /// <summary>Writes a file that one program reads. The previous one is kept next to it, with the end <c>.old</c>.</summary>
    public static void WriteFile(string path, string content, SecurityIdentifier reader)
    {
        var rights = new FileSecurity();
        Close(rights);
        rights.AddAccessRule(new(Administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        rights.AddAccessRule(new(LocalSystem, FileSystemRights.FullControl, AccessControlType.Allow));
        rights.AddAccessRule(new(reader, FileSystemRights.Read, AccessControlType.Allow));

        // The new file replaces the old one in one operation, so that a program never finds half of it.
        var temporary = path + ".new";
        File.Delete(temporary);
        using (var file = new FileInfo(temporary).Create(
            FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, rights))
        using (var writer = new StreamWriter(file))
        {
            writer.Write(content);
        }

        if (File.Exists(path))
        {
            File.Copy(path, path + ".old", overwrite: true);
        }

        File.Move(temporary, path, overwrite: true);
    }

    /// <summary>Lets an account use the private key of a certificate of the computer.</summary>
    /// <param name="thumbprint">Thumbprint.</param>
    /// <param name="user">Account of the program that shows the certificate.</param>
    public static void AllowKey(string thumbprint, SecurityIdentifier user)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        using var certificate = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false).FirstOrDefault()
            ?? throw new InvalidDataException($"The certificate {thumbprint} is not on this server any more.");
        using AsymmetricAlgorithm? key = certificate.GetECDsaPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey();
        switch (key)
        {
            case ECDsaCng ecdsa:
                Allow(ecdsa.Key, user);
                break;
            case RSACng rsa:
                Allow(rsa.Key, user);
                break;
            case RSACryptoServiceProvider old:
                // Key of an old provider: it is a file, and the right is on the file.
                var file = new FileInfo(Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    @"Microsoft\Crypto\RSA\MachineKeys", old.CspKeyContainerInfo.UniqueKeyContainerName!));
                var rights = file.GetAccessControl();
                rights.AddAccessRule(new(user, FileSystemRights.Read, AccessControlType.Allow));
                file.SetAccessControl(rights);
                break;
            default:
                throw new InvalidDataException($"The private key of the certificate {thumbprint} cannot be used.");
        }
    }

    /// <summary>Adds the right to read a key to those that it has.</summary>
    private static void Allow(CngKey key, SecurityIdentifier user)
    {
        // Names and values of the Windows API: part of the descriptor that holds the rights, and what the certificates
        // console calls "Read".
        const string property = "Security Descr";
        const CngPropertyOptions rightsOnly = (CngPropertyOptions)4;
        const int read = unchecked((int)0x80120089);

        var descriptor = new RawSecurityDescriptor(key.GetProperty(property, rightsOnly).GetValue()!, 0);
        var rights = descriptor.DiscretionaryAcl!;
        if (rights.OfType<CommonAce>().Any(a => a.SecurityIdentifier == user && a.AceQualifier == AceQualifier.AccessAllowed))
        {
            return;
        }

        rights.InsertAce(rights.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, read, user, isCallback: false, opaque: null));
        var changed = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(changed, 0);
        key.SetProperty(new(property, changed, rightsOnly));
    }

    /// <summary>Removes the inherited rights, and gives the object to the administrators.</summary>
    private static void Close(FileSystemSecurity rights)
    {
        rights.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        rights.SetOwner(Administrators);
    }
}
