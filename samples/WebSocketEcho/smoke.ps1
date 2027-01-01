# Offline check: the sample's smoke cells live in the shared test project
# (tests/CredProx.SampleSmokes, Trait Sample=WebSocketEcho) — this script is the
# per-sample entry point CI keeps calling.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..\..')
dotnet test tests/CredProx.SampleSmokes --filter "Sample=WebSocketEcho|Sample=Stamp"
exit $LASTEXITCODE