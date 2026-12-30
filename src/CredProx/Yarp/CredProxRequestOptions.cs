using System.Net.Http;

namespace CredProx;

/// <summary>
/// The per-request stash key under which the attach feature leaves the
/// <see cref="TokenRefreshTargets"/> for the cluster's
/// <see cref="TokenRefreshHandler"/>. Internal: the factory and the feature are the only
/// parties in the contract.
/// </summary>
internal static class CredProxRequestOptions
{
    public static readonly HttpRequestOptionsKey<TokenRefreshTargets> TokenRefresh =
        new("CredProx.TokenRefreshTargets");

    /// <summary>
    /// The per-request <see cref="CredProxRequestState"/>, stashed by the transform
    /// provider so the response dispatcher at the end of the outbound pipeline reaches
    /// this request's features.
    /// </summary>
    public static readonly HttpRequestOptionsKey<CredProxRequestState> RequestState =
        new("CredProx.RequestState");
}
