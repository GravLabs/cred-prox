namespace CredProx;

/// <summary>What an unlisted caller does on a route that enforces models.</summary>
public enum UnlistedCallersMode
{
    /// <summary>Refuse with <c>credprox.model_not_allowed</c>. The default.</summary>
    Refuse,

    /// <summary>Let the request through without a model check.</summary>
    Allow,
}