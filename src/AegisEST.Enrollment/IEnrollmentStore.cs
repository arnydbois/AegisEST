//===============================================================================================================
// Name        : IEnrollmentStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Storage needed by the decisions.
// Description : Interface implemented by AegisEST.Storage, and by a store in memory for the tests. All the work
//               of a decision is done in one transaction.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Inventory;

namespace AegisEST.Enrollment;

/// <summary>Access to the database. Transactions run one at a time.</summary>
public interface IEnrollmentStore
{
    /// <summary>
    /// Runs a piece of work in one transaction. What it writes is kept if it returns, and dropped if it throws.
    /// </summary>
    Task<T> TransactAsync<T>(Func<IEnrollmentSession, T> work, CancellationToken cancellationToken);
}

/// <summary>Reads and writes inside one transaction. Saving replaces the entry that has the same identifier.</summary>
public interface IEnrollmentSession
{
    /// <summary>Finds the profile of a label, or of the default label.</summary>
    CertificateProfile? FindProfileByLabel(string? label);

    /// <summary>Finds a profile by its name.</summary>
    CertificateProfile? FindProfile(string name);

    /// <summary>Finds a device by its name, without regard to case.</summary>
    Device? FindDevice(string name);

    /// <summary>Finds a device.</summary>
    Device? FindDevice(Guid id);

    /// <summary>Finds what a device may request with a profile.</summary>
    DeviceProfile? FindDeviceProfile(Guid deviceId, string profile);

    /// <summary>Lists the codes of a device for a profile.</summary>
    IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId, string profile);

    /// <summary>Lists the codes of a device.</summary>
    IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId);

    /// <summary>Finds an enrollment.</summary>
    EnrollmentRecord? FindEnrollment(Guid id);

    /// <summary>Lists the enrollments made with a key, for every device.</summary>
    IReadOnlyList<EnrollmentRecord> ListEnrollments(string publicKeyHash);

    /// <summary>Lists the enrollments of a device for a profile that started after a date.</summary>
    IReadOnlyList<EnrollmentRecord> ListEnrollments(Guid deviceId, string profile, DateTimeOffset after);

    /// <summary>Finds a certificate by the SHA-256 hash of its content.</summary>
    CertificateRecord? FindCertificate(string thumbprint);

    /// <summary>Lists the certificates of a device, for every profile.</summary>
    IReadOnlyList<CertificateRecord> ListCertificates(Guid deviceId);

    /// <summary>Finds a key that has been certified.</summary>
    DeviceKey? FindKey(string publicKeyHash);

    /// <summary>Saves a device.</summary>
    void Save(Device device);

    /// <summary>Saves a code.</summary>
    void Save(EnrollmentCode code);

    /// <summary>Saves an enrollment.</summary>
    void Save(EnrollmentRecord enrollment);

    /// <summary>Saves a certificate.</summary>
    void Save(CertificateRecord certificate);

    /// <summary>Saves a key.</summary>
    void Save(DeviceKey key);

    /// <summary>Finds the emergency stop in force, if there is one.</summary>
    IssuanceStop? FindIssuanceStop();

    /// <summary>Saves the emergency stop, or removes it.</summary>
    void SaveIssuanceStop(IssuanceStop? value);

    /// <summary>Records an alert for the operators.</summary>
    void Add(EnrollmentAlert alert);

    /// <summary>Adds an event to the audit log, in the same transaction as the change that it describes.</summary>
    void Record(AuditEntry entry);
}
