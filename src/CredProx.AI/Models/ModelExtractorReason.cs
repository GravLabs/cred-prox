namespace CredProx;

/// <summary>Why the extractor could not read a model, or that it could.</summary>
internal enum ModelExtractorReason
{
    None,
    CompressedBody,
    NonJsonBody,
    UnparseableBody,
    DuplicateModelKey,
    NoModel,
}