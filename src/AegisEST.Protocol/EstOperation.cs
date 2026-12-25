namespace AegisEST.Protocol;

/// <summary>Operations defined by RFC 7030.</summary>
public enum EstOperation
{
    /// <summary>Distribution of CA certificates.</summary>
    CaCerts,

    /// <summary>Attributes the server expects in a request.</summary>
    CsrAttrs,

    /// <summary>Initial enrollment.</summary>
    SimpleEnroll,

    /// <summary>Renewal or rekey.</summary>
    SimpleReenroll,

    /// <summary>Full CMC. Optional, not implemented.</summary>
    FullCmc,

    /// <summary>Key generation by the server. Optional, not implemented.</summary>
    ServerKeyGen,
}
