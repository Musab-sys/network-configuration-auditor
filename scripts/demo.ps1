$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
& .\.venv\Scripts\python.exe -m backend.main offline configs/samples/insecure-switch.cfg --unused-ports GigabitEthernet0/2 --output reports/insecure.json
exit $LASTEXITCODE
