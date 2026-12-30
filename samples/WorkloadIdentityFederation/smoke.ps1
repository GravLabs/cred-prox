#!/usr/bin/env pwsh
# Offline check: the sample's smoke cells live in the shared test project
# (tests/CredProx.SampleSmokes, Trait Sample=WorkloadIdentityFederation).
# The PowerShell twin of smoke.sh: the same filter, run from the repository root.
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    dotnet test tests/CredProx.SampleSmokes --filter "Sample=WorkloadIdentityFederation"
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}
exit $code
