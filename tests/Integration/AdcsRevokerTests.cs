//===============================================================================================================
// Name        : AdcsRevokerTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the revocation in AD CS.
// Description : Simulated component: reason, date and errors.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AdcsRevokerTests
//===============================================================================================================

using AegisEST.CA.ADCS;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>Calls made to AD CS, with a simulated component. A real authority is used in AdcsTests.</summary>
public sealed class AdcsRevokerTests : IDisposable
{
    private const string Config = "server\\authority";

    private readonly LabAuthority _authority = new(TimeProvider.System);
    private readonly Component _component = new();

    public void Dispose() => _authority.Dispose();

    [Fact]
    public async Task Certificate_is_revoked_for_good_and_at_once()
    {
        // The serial number of this certificate is 01: AD CS wants its two digits.
        Assert.Null(await Revoke(_authority.Chain[0]));
        Assert.Equal((Config, "01", 0, 0), _component.Call);
    }

    [Fact]
    public async Task Failure_is_reported_with_its_code()
    {
        _component.Error = unchecked((int)0x80070005);
        Assert.StartsWith("0x80070005 ", await Revoke(_authority.Chain[0]), StringComparison.Ordinal);
    }

    [Fact]
    public void Address_of_the_authority_must_be_complete() =>
        Assert.Throws<InvalidDataException>(() => new AdcsRevoker("server", () => _component));

    private Task<string?> Revoke(byte[] certificate) =>
        new AdcsRevoker(Config, () => _component).RevokeAsync(certificate, TestContext.Current.CancellationToken);

    private sealed class Component : ICertAdmin
    {
        public int Error { get; set; }

        public (string Config, string Serial, int Reason, double Date)? Call { get; private set; }

        public int IsValidCertificate(string config, string serialNumber, out int disposition) =>
            throw new NotSupportedException();

        public int GetRevocationReason(out int reason) => throw new NotSupportedException();

        public int RevokeCertificate(string config, string serialNumber, int reason, double date)
        {
            Call = (config, serialNumber, reason, date);
            return Error;
        }
    }
}
