using System.Reflection;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Problem codes are public contract, so every code the core answers with must be documented
/// in the error catalogue, and no two constants may share a value.
/// </summary>
public sealed class ProblemCodesCatalogueTests
{
    private static IReadOnlyList<string> Codes() => typeof(ProblemCodes)
        .GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToList();

    private static string Catalogue()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CredProx.slnx")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, "docs", "reference", "errors.md"));
    }

    [Fact]
    public void EveryProblemCode_IsInTheErrorCatalogue()
    {
        var catalogue = Catalogue();
        var codes = Codes();
        Assert.NotEmpty(codes);
        var missing = codes.Where(c => !catalogue.Contains('`' + c + '`', StringComparison.Ordinal)).ToList();
        Assert.Empty(missing);
    }

    [Fact]
    public void ProblemCodes_AreDistinctAndPrefixed()
    {
        var codes = Codes();
        Assert.All(codes, c => Assert.StartsWith("credprox.", c, StringComparison.Ordinal));
        Assert.Equal(codes.Count, codes.Distinct(StringComparer.Ordinal).Count());
    }
}
