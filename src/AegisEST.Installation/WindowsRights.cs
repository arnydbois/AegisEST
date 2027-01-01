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
            throw new InvalidDataException(Texts.Get("Error.UnknownAccount", account), e);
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
                throw new IOException(Texts.Get("Error.Link", part.FullName));
            }
        }

        var rights = FolderRights(user);
        if (folder.Exists)
        {
            folder.SetAccessControl(rights);
            if (user is not null)
            {
                InheritRights(folder);
            }
        }
        else
        {
            // Created with its rights, so that nobody can open it in between.
            folder.Create(rights);
        }
    }

    /// <summary>Whether a folder already exists with the rights that <see cref="CloseFolder"/> gives.</summary>
    public static bool IsClosed(string path, SecurityIdentifier? user = null) =>
        new DirectoryInfo(path) is { Exists: true } folder && Same(folder.GetAccessControl(), FolderRights(user));

    /// <summary>Whether a file already exists with the rights that <see cref="WriteFile"/> gives.</summary>
    public static bool IsReadOnlyFor(string path, SecurityIdentifier reader) =>
        new FileInfo(path) is { Exists: true } file && Same(file.GetAccessControl(), FileRights(reader));

    private static DirectorySecurity FolderRights(SecurityIdentifier? user)
    {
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

        return rights;
    }

    private static FileSecurity FileRights(SecurityIdentifier reader)
    {
        var rights = new FileSecurity();
        Close(rights);
        rights.AddAccessRule(new(Administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        rights.AddAccessRule(new(LocalSystem, FileSystemRights.FullControl, AccessControlType.Allow));
        rights.AddAccessRule(new(reader, FileSystemRights.Read, AccessControlType.Allow));
        return rights;
    }

    /// <summary>Compares the owner and the rights, whatever their order.</summary>
    private static bool Same(FileSystemSecurity current, FileSystemSecurity wanted)
    {
        return current.AreAccessRulesProtected && Administrators.Equals(current.GetOwner(typeof(SecurityIdentifier)))
            && Read(current).SetEquals(Read(wanted));

        static HashSet<(string, FileSystemRights, InheritanceFlags, PropagationFlags, AccessControlType)> Read(FileSystemSecurity rights) =>
        [
            .. rights.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Select(r => (r.IdentityReference.Value, r.FileSystemRights, r.InheritanceFlags, r.PropagationFlags, r.AccessControlType)),
        ];
    }

    /// <summary>
    /// Gives the rights of a folder to everything in it. What a program has created there keeps the rights of the account
    /// of that time: another account could not open its own log or its own database.
    /// </summary>
    private static void InheritRights(DirectoryInfo folder)
    {
        foreach (var item in folder.EnumerateFileSystemInfos())
        {
            // The target of a link is somewhere else, and is not changed.
            if (item.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                continue;
            }

            if (item is DirectoryInfo child)
            {
                var rights = child.GetAccessControl(AccessControlSections.Access);
                OnlyInherit(rights);
                child.SetAccessControl(rights);
                InheritRights(child);
            }
            else if (item is FileInfo file)
            {
                var rights = file.GetAccessControl(AccessControlSections.Access);
                OnlyInherit(rights);
                file.SetAccessControl(rights);
            }
        }

        static void OnlyInherit(FileSystemSecurity rights)
        {
            foreach (FileSystemAccessRule rule in rights.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                rights.RemoveAccessRuleSpecific(rule);
            }

            rights.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        }
    }

    /// <summary>Writes a file that one program reads. The previous one is kept next to it, with the end <c>.old</c>.</summary>
    public static void WriteFile(string path, string content, SecurityIdentifier reader)
    {
        var rights = FileRights(reader);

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
    public static void AllowKey(string thumbprint, SecurityIdentifier user) => UseKey(thumbprint, user, change: true);

    /// <summary>Whether an account already may use the private key of a certificate of the computer.</summary>
    /// <exception cref="InvalidDataException">The certificate or its key cannot be used.</exception>
    public static bool IsKeyAllowed(string thumbprint, SecurityIdentifier user) => UseKey(thumbprint, user, change: false);

    /// <summary>Finds whether an account may use a key, and lets it use the key if asked to.</summary>
    /// <returns>Whether the account already had the right.</returns>
    private static bool UseKey(string thumbprint, SecurityIdentifier user, bool change)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        using var certificate = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false).FirstOrDefault()
            ?? throw new InvalidDataException(Texts.Get("Error.MissingCertificate", thumbprint));
        using AsymmetricAlgorithm? key = certificate.GetECDsaPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey();
        switch (key)
        {
            case ECDsaCng ecdsa:
                return Allow(ecdsa.Key, user, change);
            case RSACng rsa:
                return Allow(rsa.Key, user, change);
            case RSACryptoServiceProvider old:
                // Key of an old provider: it is a file, and the right is on the file.
                var file = new FileInfo(Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    @"Microsoft\Crypto\RSA\MachineKeys", old.CspKeyContainerInfo.UniqueKeyContainerName!));
                var rights = file.GetAccessControl();
                if (rights.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                    .Any(r => r.IdentityReference == user && r.AccessControlType == AccessControlType.Allow
                        && r.FileSystemRights.HasFlag(FileSystemRights.Read)))
                {
                    return true;
                }

                if (change)
                {
                    rights.AddAccessRule(new(user, FileSystemRights.Read, AccessControlType.Allow));
                    file.SetAccessControl(rights);
                }

                return false;
            default:
                throw new InvalidDataException(Texts.Get("Error.UnusableKey", thumbprint));
        }
    }

    /// <summary>Adds the right to read a key to those that it has.</summary>
    private static bool Allow(CngKey key, SecurityIdentifier user, bool change)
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
            return true;
        }

        if (!change)
        {
            return false;
        }

        rights.InsertAce(rights.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, read, user, isCallback: false, opaque: null));
        var changed = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(changed, 0);
        key.SetProperty(new(property, changed, rightsOnly));
        return false;
    }

    /// <summary>Removes the inherited rights, and gives the object to the administrators.</summary>
    private static void Close(FileSystemSecurity rights)
    {
        rights.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        rights.SetOwner(Administrators);
    }
}
