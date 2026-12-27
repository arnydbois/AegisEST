//===============================================================================================================
// Name        : CrlPublicationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the CRL publisher.
// Description : When it asks for a CRL, and when it does not, with a simulated authority.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.CrlPublicationTests
//===============================================================================================================

using AegisEST.CA;
using AegisEST.CrlPublisher;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>When the publisher asks for a CRL, with a simulated authority. A real one is used in AdcsTests.</summary>
public sealed class CrlPublicationTests : IDisposable
{
    private readonly Clock _clock = new() { Now = DateTimeOffset.UtcNow };
    private readonly LabAuthority _lab;
    private readonly Publisher _authority;
    private readonly CrlPublication _publication;

    public CrlPublicationTests()
    {
        _lab = new(_clock);
        _authority = new(_lab);
        _publication = new(_authority, _clock, NullLogger<CrlPublication>.Instance);
    }

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _publication.Dispose();
        _lab.Dispose();
    }

    [Fact]
    public async Task Nothing_is_published_without_a_new_revocation()
    {
        var old = Issue();
        _authority.Revoke(old);
        await _authority.PublishAsync(Cancellation);
        _authority.Publications = 0;
        await Run();
        Assert.Equal(0, _authority.Publications);

        // The authority dates its CRLs a little in the past: only revocations after this date can be missing.
        Assert.Equal(_clock.Now.AddMinutes(-10), _authority.Since!.Value, TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task Several_revocations_give_one_publication()
    {
        _authority.Revoke(Issue());
        _authority.Revoke(Issue());
        await Run();
        await Run();
        Assert.Equal(1, _authority.Publications);

        _authority.Revoke(Issue());
        await Run();
        Assert.Equal(2, _authority.Publications);
    }

    [Fact]
    public async Task Failed_publication_is_tried_again()
    {
        _authority.Revoke(Issue());
        _authority.Fails = true;
        await Assert.ThrowsAsync<IOException>(Run);
        _authority.Fails = false;
        await Run();
        Assert.Equal(1, _authority.Publications);
    }

    [Fact]
    public async Task Certificate_that_never_appears_is_not_published_in_a_loop()
    {
        // After the authority has renewed its key, its old certificates are in another CRL.
        _authority.Revoke(Issue());
        _authority.Forgets = true;
        await Run();
        await Run();
        await Run();
        Assert.Equal(1, _authority.Publications);
    }

    [Fact]
    public async Task Program_publishes_by_itself()
    {
        _authority.Revoke(Issue());
        using var host = PublisherHost.Build(new() { Authority = new() { Adcs = "unused\\unused" } }, _authority);
        await host.StartAsync(Cancellation);
        for (var attempt = 0; _authority.Publications == 0 && attempt < 100; attempt++)
        {
            await Task.Delay(50, Cancellation);
        }

        await host.StopAsync(Cancellation);
        Assert.Equal(1, _authority.Publications);
    }

    private byte[] Issue()
    {
        using var key = World.NewKey();
        return _lab.Issue(World.Request(key)).Certificate;
    }

    private Task Run() => _publication.RunOnceAsync(Cancellation);

    private sealed class Publisher(LabAuthority lab) : ICrlPublisher
    {
        private readonly List<byte[]> _revoked = [];
        private byte[] _crl = lab.Crl(1);

        public int Publications { get; set; }

        public DateTimeOffset? Since { get; private set; }

        public bool Fails { get; set; }

        public bool Forgets { get; set; }

        public void Revoke(byte[] certificate) => _revoked.Add(certificate);

        public Task<byte[]> ReadCrlAsync(CancellationToken cancellationToken) => Task.FromResult(_crl);

        public Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken cancellationToken)
        {
            Since = since;
            return Task.FromResult<IReadOnlyList<string>>([.. _revoked.Select(r =>
            {
                using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(r);

                // AD CS writes them in lower case.
                return Convert.ToHexStringLower(certificate.SerialNumberBytes.Span);
            })]);
        }

        public Task PublishAsync(CancellationToken cancellationToken)
        {
            if (Fails)
            {
                throw new IOException("The authority is stopped.");
            }

            Publications++;
            _crl = lab.Crl(Publications + 1, Forgets ? [] : [.. _revoked]);
            return Task.CompletedTask;
        }
    }
}
