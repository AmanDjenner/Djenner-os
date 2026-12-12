# Pornește DJENNER OS în QEMU prin containerul de dezvoltare (QEMU nu trebuie instalat pe Windows).
#   .\scripts\qemu-run.ps1          rulare interactivă
#   .\scripts\qemu-run.ps1 -Test    rulare automată a testelor
param([switch]$Test)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Error 'Docker nu este instalat.'; exit 2 }
docker info *> $null
if ($LASTEXITCODE -ne 0) { Write-Error 'Docker Desktop nu rulează. Porniți-l și reîncercați.'; exit 2 }

$scriptArgs = @('bash', 'scripts/qemu-run.sh')
if ($Test) { $scriptArgs += '--test' }
docker compose run --rm dev @scriptArgs
exit $LASTEXITCODE
