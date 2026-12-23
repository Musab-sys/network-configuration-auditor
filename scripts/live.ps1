$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (!(Test-Path inventory.json)) { Copy-Item inventory.example.json inventory.json }
if (Test-Path local-credentials.json) {
    $credentials = Get-Content local-credentials.json -Raw | ConvertFrom-Json
    $env:AUDIT_PASSWORD = $credentials.AUDIT_PASSWORD
} else {
    $env:AUDIT_PASSWORD = [Net.NetworkCredential]::new('', (Read-Host 'Lab SSH password' -AsSecureString)).Password
}
try {
    & .\.venv\Scripts\python.exe -m backend.main live inventory.json --output reports/live.json
    if ($LASTEXITCODE -ne 0) { throw 'One or more devices could not be audited.' }
} finally {
    Remove-Item Env:AUDIT_PASSWORD -ErrorAction SilentlyContinue
}
