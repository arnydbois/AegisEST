//===============================================================================================================
// Name        : RequestReadTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the reading of the requests.
// Description : Valid, altered and ambiguous requests, random damage, and requests made by OpenSSL.
// Usage       : dotnet run --project tests/Security -- -class AegisEST.Tests.Security.RequestReadTests
//===============================================================================================================

using System.Diagnostics;
using System.Security.Cryptography;
using AegisEST.Security;

namespace AegisEST.Tests.Security;

/// <summary>Reading of requests, including those that are altered, ambiguous or made by another program.</summary>
public class RequestReadTests
{
    [Fact, Trait("Requirement", "E-04")]
    public void E04_a_valid_request_is_read()
    {
        var der = Requests.Create(attributes: [Requests.TextAttribute(Oids.ChallengePassword, "value")]);

        var request = Requests.Read(der);

        Assert.Equal(der, request.Der);
        Assert.Equal(Oids.EcPublicKey, request.KeyAlgorithm);
        Assert.Equal(Oids.Secp384r1, request.Curve);
        Assert.Equal(Oids.EcdsaWithSha384, request.SignatureAlgorithm);
        Assert.Equal("value", request.ChallengePassword);
        Assert.Single(request.AlternativeNames);
    }

    [Fact, Trait("Requirement", "E-04")]
    public void E04_a_changed_request_is_refused()
    {
        var der = Requests.Create();
        var position = der.AsSpan().IndexOf("sw-lab-01"u8);
        der[position] = (byte)'x';

        Assert.False(EstCertificationRequest.TryRead(der, out _, out var error));
        Assert.Equal(RequestReadError.InvalidSignature, error);
    }

    [Fact]
    public void Trailing_data_is_refused() => AssertMalformed([.. Requests.Create(), 0]);

    [Fact]
    public void Unknown_version_is_refused() => AssertMalformed(Requests.CreateRaw(_ => { }, version: 1));

    [Fact]
    public void Repeated_extension_request_is_refused() => AssertMalformed(Requests.CreateRaw(w =>
    {
        Requests.WriteNames(w, "a.example.com");
        Requests.WriteNames(w, "b.example.com");
    }));

    [Fact]
    public void Repeated_extension_is_refused() =>
        AssertMalformed(Requests.CreateRaw(w => Requests.WriteNames(w, "a.example.com", "b.example.com")));

    [Fact]
    public void Hand_made_request_is_accepted_when_unambiguous() =>
        Assert.Single(Requests.Read(Requests.CreateRaw(w => Requests.WriteNames(w, "a.example.com"))).AlternativeNames);

    [Fact]
    public void Key_with_a_second_encoding_is_refused() =>
        AssertMalformed(Requests.CreateRaw(_ => { }, unusedBit: true));

    [Fact]
    public void Damaged_input_never_throws()
    {
        var der = Requests.Create();
        var random = new Random(7030);
        for (var i = 0; i < 3000; i++)
        {
            var copy = der.ToArray();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                copy[random.Next(copy.Length)] = (byte)random.Next(256);
            }

            var length = random.Next(4) == 0 ? random.Next(copy.Length) : copy.Length;
            if (!copy.AsSpan(0, length).SequenceEqual(der))
            {
                Assert.False(EstCertificationRequest.TryRead(copy.AsSpan(0, length), out _, out _));
            }
        }
    }

    [Theory]
    [InlineData("-sha256", Oids.EcdsaWithSha256)]
    [InlineData("-sha384", Oids.EcdsaWithSha384)]
    public void Request_made_by_OpenSSL_is_accepted(string digest, string algorithm)
    {
        var folder = Directory.CreateTempSubdirectory("aegisest-");
        try
        {
            var output = Path.Combine(folder.FullName, "request");
            var start = new ProcessStartInfo("openssl")
            {
                RedirectStandardError = true,
            };
            foreach (var argument in (string[])
                ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", digest, "-batch",
                 "-keyout", Path.Combine(folder.FullName, "key"), "-subj", "/CN=sw-lab-01.example.com",
                 "-addext", "subjectAltName=DNS:sw-lab-01.example.com,IP:192.0.2.10", "-outform", "DER", "-out", output])
            {
                start.ArgumentList.Add(argument);
            }

            using var process = StartOrSkip(start);
            var errors = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, errors);

            var request = Requests.Read(File.ReadAllBytes(output));

            Assert.Equal(algorithm, request.SignatureAlgorithm);
            Assert.Equal(2, request.AlternativeNames.Count);
            Assert.Empty(new RequestPolicy().Check(request));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private static Process StartOrSkip(ProcessStartInfo start)
    {
        try
        {
            return Process.Start(start)!;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Assert.Skip("OpenSSL is not installed.");
            throw;
        }
    }

    private static void AssertMalformed(byte[] der)
    {
        Assert.False(EstCertificationRequest.TryRead(der, out _, out var error));
        Assert.Equal(RequestReadError.Malformed, error);
    }

    [Fact]
    public void Compressed_key_is_refused_because_one_key_must_have_one_encoding()
    {
        Assert.False(EstCertificationRequest.TryRead(Requests.CreateRaw(_ => { }, compressed: true), out _, out var error));
        Assert.Equal(RequestReadError.Malformed, error);
    }
}
