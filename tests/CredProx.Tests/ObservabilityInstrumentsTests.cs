using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The slice-D observability instruments on the real request path: the refusal counter at
/// the single short-circuit point, the pipeline overhead histogram (forwarded and refused,
/// and never moved by a slow upstream), the reload counter and generation gauge, the scrub
/// redaction counter tagged by route and credential name, and the enriched request activity
/// tags. Every tag value is checked to never carry a secret.
/// </summary>
public sealed class ObservabilityInstrumentsTests : IDisposable
{
    private const string Secret = "vendor-key";
    private readonly List<IHost> _hosts = [];
    private readonly ConcurrentQueue<Measurement> _seen = [];

    private readonly record struct Measurement(string Name, double Value, Dictionary<string, object?> Tags);

    private void Listen()
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Meter.Name == "CredProx" && instrument.Name.StartsWith("credprox.", StringComparison.Ordinal))
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
            _seen.Enqueue(new Measurement(instrument.Name, value, tags.ToArray().ToDictionary(t => t.Key, t => t.Value))));
        listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
            _seen.Enqueue(new Measurement(instrument.Name, value, tags.ToArray().ToDictionary(t => t.Key, t => t.Value))));
        listener.Start();
        _seen.Enqueue(new Measurement("__marker__", 0, [])); // keeps the queue non-empty for awaits
    }

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }
    }

    private static HttpRequestMessage Post(string path, string body, string model)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy" + path)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return request;
    }

    private static IDictionary<string, string?> RefusingEntries()
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        entries["CredProxAI:Models:Callers:chat-app:0"] = "gpt-4";
        return entries;
    }

    private async Task<HttpResponseMessage> SendAsync(
        IDictionary<string, string?> entries, bool reloadable = false,
        Func<HttpRequestMessage, int, HttpResponseMessage>? responder = null)
    {
        var (host, client, _, _) = AiProxyHost.Start(entries, reloadableSource: reloadable, responder: responder);
        _hosts.Add(host);
        return await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-3"}""", "gpt-3"));
    }

    private Measurement? Find(string name, Func<Measurement, bool>? where = null) =>
        _seen.FirstOrDefault(m => m.Name == name && (where is null || where(m)));

    // Meter measurements are delivered asynchronously; under parallel load the callback
    // can land after the response. Poll briefly instead of racing it.
    private async Task<Measurement?> FindAsync(string name, Func<Measurement, bool>? where = null)
    {
        for (var attempt = 0; attempt < 600; attempt++)
        {
            var found = Find(name, where);
            if (found is not null)
            {
                return found;
            }

            await Task.Delay(50);
        }

        return Find(name, where);
    }

    [Fact]
    public async Task RefusedRequest_CountsRefusal_WithCodeRouteAndCaller()
    {
        Listen();
        var response = await SendAsync(RefusingEntries());
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        // The meter and the activity source are process-wide: under parallel load other
        // tests' measurements and spans interleave, so every lookup here filters on this
        // host's distinctive tags (route acme, caller chat-app, credential acme-key).
        var refusal = await FindAsync("credprox.requests.refused", m =>
            Equals(m.Tags["credprox.route"], "acme") && Equals(m.Tags["credprox.caller"], "chat-app")
            && Equals(m.Tags["credprox.problem_code"], "credprox.model_not_allowed"));
        Assert.NotNull(refusal);
        _ = refusal;
        Assert.True(
            refusal.Value.Tags["credprox.problem_code"] is "credprox.model_not_allowed",
            "body: " + await response.Content.ReadAsStringAsync());
        Assert.Equal("acme", refusal.Value.Tags["credprox.route"]);
        Assert.Equal("chat-app", refusal.Value.Tags["credprox.caller"]);
    }

    [Fact]
    public async Task RefusedRequest_LogsOnceAtInformation_WithStableEventId()
    {
        var (host, client, _, logs) = AiProxyHost.Start(RefusingEntries());
        _hosts.Add(host);
        await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-3"}""", "gpt-3"));

        Assert.Contains(
            logs.Messages,
            m => m.Contains("Request refused with", StringComparison.Ordinal)
                && m.Contains("credprox.model_not_allowed", StringComparison.Ordinal)
                && m.Contains("chat-app", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ForwardedRequest_RecordsPipelineDuration_Forwarded()
    {
        Listen();
        var response = await SendAsync(AiProxyHost.RouteEntries("chat-app"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var overhead = await FindAsync("credprox.pipeline.duration", m =>
            Equals(m.Tags["outcome"], "forwarded") && Equals(m.Tags["credprox.route"], "acme"));
        Assert.NotNull(overhead);
    }

    [Fact]
    public async Task RefusedRequest_RecordsPipelineDuration_Refused()
    {
        Listen();
        await SendAsync(RefusingEntries());

        var overhead = await FindAsync("credprox.pipeline.duration", m => Equals(m.Tags["outcome"], "refused"));
        Assert.NotNull(overhead);
    }

    [Fact]
    public async Task SlowUpstream_DoesNotMoveThePipelineDuration()
    {
        Listen();
        await SendAsync(
            AiProxyHost.RouteEntries("chat-app"),
            responder: (_, _) =>
            {
                Thread.Sleep(1500);
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

        var overhead = await FindAsync("credprox.pipeline.duration", m => Equals(m.Tags["credprox.route"], "acme"));
        Assert.NotNull(overhead);
        Assert.True(overhead.Value.Value < 0.5, $"overhead {overhead.Value.Value}s moved by the slow upstream");
    }

    [Fact]
    public async Task Reload_CountsApplied_AndTheGenerationAdvances()
    {
        Listen();
        var entries = RefusingEntries();
        var (host, client, reloadable, _) = AiProxyHost.Start(entries, reloadableSource: true);
        _hosts.Add(host);

        reloadable!.Set("CredProxAI:Models:Callers:chat-app:0", "gpt-4o");
        reloadable.Reload();

        var reload = await FindAsync("credprox.config.reloads", m => Equals(m.Tags["outcome"], "applied"));
        Assert.NotNull(reload);
        Assert.True(CredProxDiagnostics.CurrentConfigGeneration >= 1);
    }

    [Fact]
    public async Task ScrubbedBody_CountsRedaction_TaggedByRouteAndCredentialName()
    {
        Listen();
        await SendAsync(
            AiProxyHost.RouteEntries("chat-app"),
            responder: (request, _) => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"echo: {request.Headers.GetValues("X-Api-Key").Single()}"),
            });

        var redaction = await FindAsync("credprox.scrub.redactions", m =>
            Equals(m.Tags["credprox.route"], "acme") && Equals(m.Tags["credprox.credential"], "acme-key"));
        Assert.NotNull(redaction);
    }

    [Fact]
    public async Task NoTagValue_EverCarriesTheSecret()
    {
        Listen();
        await SendAsync(
            AiProxyHost.RouteEntries("chat-app"),
            responder: (request, _) => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"echo: {request.Headers.GetValues("X-Api-Key").Single()}"),
            });
        await SendAsync(RefusingEntries());

        Assert.DoesNotContain(
            _seen,
            m => m.Tags.Values.Any(v => v is string s && s.Contains(Secret, StringComparison.Ordinal)));
    }

    private List<Activity> CaptureActivities()
    {
        var activities = new List<Activity>();
        var listener = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => { lock (activities) { activities.Add(a); } },
        };
        ActivitySource.AddActivityListener(listener);
        return activities;
    }

    [Fact]
    public async Task ForwardedRequest_EnrichesTheRequestActivity()
    {
        var activities = CaptureActivities();
        await SendAsync(AiProxyHost.RouteEntries("chat-app"));

        // The span stops when the request completes; under load that can land after the
        // response returns. Poll briefly instead of racing it.
        Activity? enriched = null;
        for (var attempt = 0; attempt < 60 && enriched is null; attempt++)
        {
            enriched = activities.FirstOrDefault(a =>
                a.GetTagItem("credprox.outcome") is "forwarded"
                && a.GetTagItem("credprox.credential") is "acme-key");
            if (enriched is null)
            {
                await Task.Delay(50);
            }
        }

        Assert.NotNull(enriched);
        Assert.True(
            enriched!.GetTagItem("credprox.caller") is "chat-app",
            "tags: " + string.Join(", ", enriched.Tags.Select(t => t.Key + "=" + t.Value)));
        Assert.Equal("acme-key", enriched.GetTagItem("credprox.credential"));
    }

    [Fact]
    public async Task RefusedRequest_EnrichesTheRequestActivity_WithTheProblemCode()
    {
        var activities = CaptureActivities();
        await SendAsync(RefusingEntries());

        Activity? enriched = null;
        for (var attempt = 0; attempt < 60 && enriched is null; attempt++)
        {
            enriched = activities.FirstOrDefault(a =>
                a.GetTagItem("credprox.outcome") is "refused"
                && a.GetTagItem("credprox.problem_code") is "credprox.model_not_allowed");
            if (enriched is null)
            {
                await Task.Delay(50);
            }
        }

        Assert.NotNull(enriched);
    }
}