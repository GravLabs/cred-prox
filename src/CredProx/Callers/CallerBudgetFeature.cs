using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Model;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.ApplyCallerBudget"/> feature: an
/// authenticated caller that declares a <c>Limits</c> budget gets at most
/// <c>PermitsPerInterval</c> requests per window per cluster; beyond it the request answers
/// <c>429 credprox.caller_throttled</c> with <c>Retry-After</c> (time to the window reset)
/// before header shaping and credential attachment, so a rejected request never touches a
/// token endpoint or the upstream. Unlike the cluster throttle there is no queueing:
/// the budget protects the other callers from this one, so waiting would hold the shared
/// resource it exists to protect.
/// </summary>
/// <remarks>
/// The budget is per caller app: the key id never enters the budget key (rotation must not
/// reset it) and neither does any end-user or partition value (per-user tokens
/// share the app's budget). Runs after <see cref="Stage.AuthorizeOperation"/> (a
/// blocked operation never consumes budget) and after
/// <see cref="Stage.ResolveDestination"/> (per-cluster overrides key on the resolved
/// cluster). Single-instance, in-memory scope.
/// </remarks>
internal sealed class CallerBudgetFeature(
    CallerRegistryProvider registryProvider,
    CallerBudgetRegistry budgets,
    ILogger<CallerBudgetFeature> logger) : IRequestFeature
{
    private readonly CallerRegistryProvider _registryProvider =
        registryProvider ?? throw new ArgumentNullException(nameof(registryProvider));
    private readonly CallerBudgetRegistry _budgets =
        budgets ?? throw new ArgumentNullException(nameof(budgets));
    private readonly ILogger<CallerBudgetFeature> _logger =
        logger ?? throw new ArgumentNullException(nameof(logger));

    /// <inheritdoc />
    public Stage Stage => Stage.ApplyCallerBudget;

    /// <inheritdoc />
    public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Features.Get<CredProxRequestState>() is not { } state)
        {
            return ValueTask.CompletedTask; // not running inside the CredProx transform
        }

        if (context.Features.Get<CallerIdentity>() is not { } identity)
        {
            return ValueTask.CompletedTask; // anonymous route or caller auth not registered
        }

        if (!_registryProvider.Current.TryGet(identity.CallerId, out var caller) || caller.Limits is not { } limits)
        {
            // Gone from the live registry: the allow-list stage already failed closed on
            // the same snapshot; the budget adds no auth. No Limits: unlimited.
            return ValueTask.CompletedTask;
        }

        var clusterId = context.Features.Get<IReverseProxyFeature>()?.Cluster?.Config?.ClusterId
            ?? context.Features.Get<IReverseProxyFeature>()?.Route?.Config?.ClusterId;

        var (permits, interval) = Effective(limits, clusterId);
        if (permits <= 0)
        {
            return ValueTask.CompletedTask; // disabled for this cluster (0 disables)
        }

        var clusterKey = clusterId ?? CallerBudgetRegistry.DefaultClusterKey;
        // The budget bounds the admission rate per window; the held bound keeps the
        // inbound windows themselves bounded. 0 disables the held bound.
        var maxHeld = EffectiveMaxHeldInbound(limits, clusterId);
        var heldWindow = false;
        TimeSpan retryAfter;
        if (maxHeld > 0)
        {
            if (!_budgets.TryBegin(identity.CallerId, clusterKey, permits, interval, maxHeld, out retryAfter))
            {
                return AbortBudgetAsync(state, identity, clusterKey, retryAfter, "held inbound window bound");
            }

            heldWindow = true;
        }
        else if (!_budgets.TryAcquire(identity.CallerId, clusterKey, permits, interval, out retryAfter))
        {
            return AbortBudgetAsync(state, identity, clusterKey, retryAfter, "request budget");
        }

        // Only a request that took a window releases one; the disabled-bound path
        // never holds, so it must not decrement a counter nobody incremented.
        if (heldWindow)
        {
            EndHeldWindowOnCompleted(context, identity.CallerId, clusterKey);
        }

        return ValueTask.CompletedTask;
    }

    // The release callback lives in its own method so its closure is allocated only
    // when a window is held; captured in ApplyAsync, the compiler would allocate it on
    // every request, including the unlimited callers that never reach this point.
    private void EndHeldWindowOnCompleted(HttpContext context, string callerId, string clusterKey) =>
        context.Response.OnCompleted(() =>
        {
            _budgets.End(callerId, clusterKey);
            return Task.CompletedTask;
        });

    private ValueTask AbortBudgetAsync(
        CredProxRequestState state, CallerIdentity identity, string clusterKey, TimeSpan retryAfter, string bound)
    {
        _logger.LogWarning(
            "Caller '{Caller}' was refused for cluster '{Cluster}': the {Bound} was exhausted; retry after {RetryAfter}.",
            identity.CallerId, clusterKey, bound, retryAfter);
        CredProxDiagnostics.CallerBudgetRejections.Add(
            1,
            new KeyValuePair<string, object?>("credprox.caller", identity.CallerId),
            new KeyValuePair<string, object?>("credprox.cluster", clusterKey));

        return state.AbortAsync(
            StatusCodes.Status429TooManyRequests,
            ProblemCodes.CallerThrottled,
            "The caller exceeded its request budget for this destination. Try again later.",
            retryAfter);
    }

    // The held bound's default is the larger of the constant floor and the caller's
    // effective per-window budget for the cluster (after the per-cluster override), so
    // a generous budget that streams long responses is not refused by the floor; an
    // explicit MaxHeldInbound still wins and 0 still disables.
    internal static int EffectiveMaxHeldInbound(CallerLimits limits, string? clusterId)
    {
        var (permits, _) = Effective(limits, clusterId);
        return limits.MaxHeldInbound ?? Math.Max(CallerLimits.DefaultMaxHeldInbound, permits);
    }

    // Per-cluster override replaces the caller default field by field (null inherits —
    // the CredProx.Operations ThrottleClusterOptions idiom); 0 permits disables for that cluster.
    internal static (int Permits, TimeSpan Interval) Effective(CallerLimits limits, string? clusterId)
    {
        if (clusterId is not null && limits.Clusters.TryGetValue(clusterId, out var cluster))
        {
            return (cluster.PermitsPerInterval ?? limits.PermitsPerInterval, cluster.Interval ?? limits.Interval);
        }

        return (limits.PermitsPerInterval, limits.Interval);
    }
}
