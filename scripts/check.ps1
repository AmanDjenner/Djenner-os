# Verificările T1 + T2 + T4 (docs/TESTING.md), direct pe Windows.
# Cargo scrie progresul pe stderr; succesul se judecă doar după $LASTEXITCODE.
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')

function Invoke-Step([string]$Title, [scriptblock]$Cmd) {
    Write-Host "== $Title =="
    & $Cmd 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { Write-Host "EROARE: pasul '$Title' a eșuat" -ForegroundColor Red; exit 1 }
}

Invoke-Step 'format'          { cargo fmt --all -- --check }
Invoke-Step 'clippy'          { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Step 'teste pe host'   { cargo test --workspace }
Invoke-Step 'build none'      { cargo build -p djenner-abi --target x86_64-unknown-none }
Invoke-Step 'build mm none'   { cargo build -p djenner-mm --target x86_64-unknown-none }
Invoke-Step 'build uefi'      { cargo build -p djenner-abi --target x86_64-unknown-uefi }
Push-Location boot
Invoke-Step 'boot fmt'      { cargo fmt -- --check }
Invoke-Step 'boot clippy'   { cargo clippy --release -- -D warnings }
Invoke-Step 'boot build'    { cargo build --release }
Pop-Location
Push-Location user
Invoke-Step 'user fmt'    { cargo fmt --all -- --check }
Invoke-Step 'user clippy' { cargo clippy --release --workspace -- -D warnings }
Invoke-Step 'user build'  { cargo build --release }
Pop-Location
Push-Location kernel
Invoke-Step 'kernel fmt'    { cargo fmt -- --check }
Invoke-Step 'kernel clippy' { cargo clippy --release -- -D warnings }
Invoke-Step 'kernel build'  { cargo build --release }
Pop-Location
Write-Host 'REZULTAT: toate verificările au trecut' -ForegroundColor Green
