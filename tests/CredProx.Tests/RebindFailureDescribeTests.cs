using System.Reflection;
using System.Reflection.Emit;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Direct pins of <see cref="RebindFailure.Describe"/>: which exceptions may have their
/// message logged after a refused rebind. Only CredProx's six shipped assemblies, matched by
/// exact name, vouch for a value-free message; anything else logs its type only.
/// </summary>
public sealed class RebindFailureDescribeTests
{
    private const string FakeSecret = "fake-secret-123";

    [Fact]
    public void ForeignException_GivesTheTypeOnly()
    {
        var text = RebindFailure.Describe(new HttpRequestException($"upstream rejected {FakeSecret}"));

        Assert.Equal("HttpRequestException", text);
        Assert.DoesNotContain(FakeSecret, text, StringComparison.Ordinal);
    }

    [Fact]
    public void OwnException_FromCredProx_GivesTypeAndMessage()
    {
        var text = RebindFailure.Describe(new CallerKeyBindException("Caller 'app-a' key 'k1' has no KeyHash."));

        Assert.Equal("CallerKeyBindException: Caller 'app-a' key 'k1' has no KeyHash.", text);
    }

    [Fact]
    public void OwnException_FromAbstractions_GivesTypeAndMessage()
    {
        var text = RebindFailure.Describe(new TokenValidationException("issuer not trusted"));

        Assert.Equal("TokenValidationException: issuer not trusted", text);
    }

    // CredProx.Azure, .Identity, .Operations and .Testing define no exception type, so each
    // shipped name is exercised with an exception type emitted into an assembly of exactly
    // that name: the rule is the assembly name, which this pins one entry at a time.
    [Theory]
    [InlineData("CredProx")]
    [InlineData("CredProx.Abstractions")]
    [InlineData("CredProx.Azure")]
    [InlineData("CredProx.Identity")]
    [InlineData("CredProx.Operations")]
    [InlineData("CredProx.Testing")]
    public void ExceptionFromEachShippedAssemblyName_CountsAsOwn(string assemblyName)
    {
        var exception = EmitException(assemblyName, "registry entry 'app-a' is invalid");

        Assert.Equal("EmittedException: registry entry 'app-a' is invalid", RebindFailure.Describe(exception));
    }

    [Theory]
    [InlineData("CredProx.Tests")]
    [InlineData("CredProx.Extras")]
    [InlineData("credprox")]
    [InlineData("CredProx.Azure.Host")]
    public void ExceptionFromANearMissAssemblyName_IsForeign(string assemblyName)
    {
        var exception = EmitException(assemblyName, FakeSecret);

        Assert.Equal("EmittedException", RebindFailure.Describe(exception));
    }

    [Fact]
    public void TestAssemblyException_InACredProxNamespace_IsForeign()
    {
        Assert.StartsWith("CredProx", typeof(HostSourceException).Namespace, StringComparison.Ordinal);

        var text = RebindFailure.Describe(new HostSourceException(FakeSecret));

        Assert.Equal("HostSourceException", text);
    }

    [Fact]
    public void OptionsValidationException_GivesTheFailuresJoined()
    {
        var exception = new OptionsValidationException(
            Options.DefaultName,
            typeof(object),
            ["CredProx:Callers:app-a:Keys:0:KeyId is required.", "CredProx:Callers:app-b:Keys:0:KeyHash is required."]);

        Assert.Equal(
            "OptionsValidationException: CredProx:Callers:app-a:Keys:0:KeyId is required.; CredProx:Callers:app-b:Keys:0:KeyHash is required.",
            RebindFailure.Describe(exception));
    }

    [Fact]
    public void OptionsValidationException_WithFailures_UsesTheFailuresNotTheMessage()
    {
        // OptionsValidationException is not sealed: a subtype's message is not the failures'.
        var exception = new MessageOverridingValidationException(["KeyId is required."], "other text");

        Assert.Equal("MessageOverridingValidationException: KeyId is required.", RebindFailure.Describe(exception));
    }

    [Fact]
    public void OptionsValidationException_WithoutFailures_FallsBackToTheMessage()
    {
        var exception = new MessageOverridingValidationException([], "validation refused the options");

        Assert.Equal(
            "MessageOverridingValidationException: validation refused the options",
            RebindFailure.Describe(exception));
    }

    private static Exception EmitException(string assemblyName, string message)
    {
        var assembly = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName(assemblyName), AssemblyBuilderAccess.Run);
        var module = assembly.DefineDynamicModule(assemblyName);
        var type = module.DefineType(
            "CredProx.EmittedException", TypeAttributes.Public | TypeAttributes.Sealed, typeof(Exception));
        var constructor = type.DefineConstructor(MethodAttributes.Public, CallingConventions.Standard, [typeof(string)]);
        var il = constructor.GetILGenerator();
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldarg_1);
        il.Emit(OpCodes.Call, typeof(Exception).GetConstructor([typeof(string)])!);
        il.Emit(OpCodes.Ret);
        var created = type.CreateType();
        Assert.Equal(assemblyName, created.Assembly.GetName().Name);
        return (Exception)Activator.CreateInstance(created, message)!;
    }

    private sealed class HostSourceException(string message) : Exception(message);

    private sealed class MessageOverridingValidationException(IEnumerable<string> failures, string message)
        : OptionsValidationException(Options.DefaultName, typeof(object), failures)
    {
        public override string Message { get; } = message;
    }
}
