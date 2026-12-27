//===============================================================================================================
// Name        : ChannelBindingTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the channel binding.
// Description : Correct, wrong and missing values, and versions of TLS where they cannot be verified.
// Usage       : dotnet run --project tests/Security -- -class AegisEST.Tests.Security.ChannelBindingTests
//===============================================================================================================

using System.Security.Authentication;
using AegisEST.Security;

namespace AegisEST.Tests.Security;

/// <summary>Channel binding: P-01, P-02 and P-05 of the conformance matrix.</summary>
public class ChannelBindingTests
{
    private static readonly byte[] Value = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    [Fact, Trait("Requirement", "P-01")]
    public void P01_value_is_verified_over_TLS_1_2()
    {
        var sent = Convert.ToBase64String(Value);
        Assert.Equal(ChannelBindingResult.Verified, Check(SslProtocols.Tls12, sent));
        Assert.Equal(ChannelBindingResult.Mismatch, Check(SslProtocols.Tls12, "other"));
        Assert.Equal(ChannelBindingResult.Mismatch, Check(SslProtocols.Tls12, ""));
    }

    [Fact, Trait("Requirement", "P-01"), Trait("Requirement", "P-05")]
    public void P01_P05_value_is_refused_where_it_cannot_be_verified()
    {
        var sent = Convert.ToBase64String(Value);
        Assert.Equal(ChannelBindingResult.NotVerifiable, Check(SslProtocols.Tls13, sent));
        Assert.Equal(ChannelBindingResult.NotVerifiable, ChannelBinding.Check(SslProtocols.Tls12, [], sent, false));
    }

    [Fact, Trait("Requirement", "P-02")]
    public void P02_missing_value_depends_on_the_profile()
    {
        Assert.Equal(ChannelBindingResult.NotProvided, Check(SslProtocols.Tls12, null));
        Assert.Equal(ChannelBindingResult.Missing, ChannelBinding.Check(SslProtocols.Tls12, Value, null, true));
        Assert.Equal(ChannelBindingResult.Missing, ChannelBinding.Check(SslProtocols.Tls13, [], null, true));
    }

    private static ChannelBindingResult Check(SslProtocols protocol, string? sent) =>
        ChannelBinding.Check(protocol, Value, sent, required: false);
}
