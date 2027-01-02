using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;

namespace CredProx.Tests;

/// <summary>
/// An in-memory configuration source whose reload can be triggered on demand, so reload
/// behaviour can be tested without file watchers.
/// </summary>
internal sealed class ReloadableMemoryConfigurationSource : IConfigurationSource
{
    private readonly IDictionary<string, string?> _data;

    public ReloadableMemoryConfigurationSource(IDictionary<string, string?> data) => _data = data;

    public IConfigurationProvider Build(IConfigurationBuilder builder) =>
        new ReloadableMemoryConfigurationProvider(new MemoryConfigurationSource { InitialData = _data });
}

internal sealed class ReloadableMemoryConfigurationProvider : MemoryConfigurationProvider
{
    public ReloadableMemoryConfigurationProvider(MemoryConfigurationSource source)
        : base(source)
    {
    }

    /// <summary>
    /// Fires the configuration reload token, swapping in a fresh one — the same thing a
    /// real file or Key Vault reload does under the hood.
    /// </summary>
    public void Reload() => OnReload();
    /// <summary>Changes a key's value in place, for a reload that swaps a secret reference.</summary>
    public new void Set(string key, string? value) => Data[key] = value;

    /// <summary>
    /// Removes a key outright (a reload where the key is gone, not merely emptied) —
    /// <c>Set(key, null)</c> would leave the configuration child present.
    /// </summary>
    public void Remove(string key) => Data.Remove(key);

    /// <summary>
    /// Simulates a reload that FAILS to parse: the provider loses its data and no reload
    /// token ever fires — the shape JsonConfigurationProvider leaves behind when a watched
    /// file truncates mid-write (Data cleared, the parse throws, ConfigurationRoot never
    /// reaches OnReload). The d6 lever-2 witness: live readers starve with no signal.
    /// </summary>
    public void FailReload() => Data.Clear();
}
