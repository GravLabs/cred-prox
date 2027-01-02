using System.Text.Json;

namespace CredProx;

/// <summary>
/// Reads the model a request asks for, in one of two forms the route's opt-in names. The
/// <c>body</c> form reads the JSON body's <c>model</c> property — top level only, through a
/// real reader, so a key spelled with escapes (<c>“\u006Dodel”</c>) counts as the same key and
/// a duplicated <c>model</c> key is refused instead of last-wins. The <c>azure-deployment</c>
/// form reads the deployment segment of the Azure OpenAI path
/// (<c>/openai/deployments/{name}/…</c>) as the vendor receives it and never reads the body.
/// Every shape it cannot be sure of is a reason, never a guess.
/// </summary>
internal static class ModelExtractor
{
    /// <summary>The Azure OpenAI deployment path form: …/deployments/{name}/…</summary>
    private const string DeploymentsSegment = "/deployments/";

    internal static string? Extract(
        byte[] body,
        string? mediaType,
        string? contentEncoding,
        string path,
        bool azureForm,
        out ModelExtractorReason reason)
    {
        // The Azure path form carries the model in the path; it needs no body at all.
        if (azureForm)
        {
            if (TryAzureDeployment(path, out var deployment))
            {
                reason = ModelExtractorReason.None;
                return deployment;
            }

            reason = ModelExtractorReason.NoModel;
            return null;
        }

        if (!string.IsNullOrEmpty(contentEncoding)
            && !contentEncoding.Equals("identity", StringComparison.OrdinalIgnoreCase))
        {
            reason = ModelExtractorReason.CompressedBody;
            return null;
        }

        if (mediaType is null
            || !(mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase)
                || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase)))
        {
            reason = ModelExtractorReason.NonJsonBody;
            return null;
        }

        string? model = null;
        var seen = false;
        try
        {
            var reader = new Utf8JsonReader(body);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                // Only a top-level JSON object carries a model; an array or any other
                // root is not a body this form reads.
                reason = ModelExtractorReason.UnparseableBody;
                return null;
            }

            while (reader.Read())
            {
                if (reader.CurrentDepth != 1 || reader.TokenType != JsonTokenType.PropertyName)
                {
                    continue;
                }

                // The reader decodes escapes itself, so \u006Dodel arrives as "model".
                if (!reader.ValueTextEquals("model"u8))
                {
                    reader.Skip();
                    continue;
                }

                if (seen)
                {
                    reason = ModelExtractorReason.DuplicateModelKey;
                    return null;
                }

                seen = true;
                if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                {
                    reason = ModelExtractorReason.UnparseableBody;
                    return null;
                }

                model = reader.GetString();
            }
        }
        catch (JsonException)
        {
            reason = ModelExtractorReason.UnparseableBody;
            return null;
        }

        if (!seen || model is null || model.Length == 0)
        {
            reason = ModelExtractorReason.NoModel;
            return null;
        }

        reason = ModelExtractorReason.None;
        return model;
    }

    /// <summary>The fixed counter bucket for each reason.</summary>
    internal static string ReasonName(ModelExtractorReason reason) => reason switch
    {
        ModelExtractorReason.CompressedBody => "compressed_body",
        ModelExtractorReason.NonJsonBody => "non_json_body",
        ModelExtractorReason.UnparseableBody => "unparseable_body",
        ModelExtractorReason.DuplicateModelKey => "duplicate_model_key",
        ModelExtractorReason.NoModel => "no_model",
        _ => "unknown",
    };

    private static bool TryAzureDeployment(string path, out string deployment)
    {
        deployment = string.Empty;
        var at = path.IndexOf(DeploymentsSegment, StringComparison.Ordinal);
        if (at < 0)
        {
            return false;
        }

        var rest = path[(at + DeploymentsSegment.Length)..];
        var slash = rest.IndexOf('/');
        if (slash <= 0)
        {
            return false;
        }

        deployment = rest[..slash];
        return true;
    }
}