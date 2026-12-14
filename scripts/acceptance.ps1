$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path $PSScriptRoot -Parent
Push-Location $ProjectRoot

function Assert-LastExit([string]$Step) {
  if ($LASTEXITCODE -ne 0) {
    throw "$Step failed with exit code $LASTEXITCODE"
  }
}

try {
  Write-Host "== MoonBit version =="
  moon version
  Assert-LastExit "moon version"

  Write-Host "== Native tests =="
  moon test --target native --deny-warn
  Assert-LastExit "native tests"

  Write-Host "== JavaScript checks =="
  moon check --target js --deny-warn
  Assert-LastExit "JavaScript checks"

  Write-Host "== Wasm-GC checks =="
  moon check --target wasm-gc --deny-warn
  Assert-LastExit "Wasm-GC checks"

  Write-Host "== Package =="
  moon package --list
  Assert-LastExit "package"

  Write-Host "== CLI help =="
  moon run cmd/main --target native -- --help | Out-Host
  Assert-LastExit "CLI help"

  Write-Host "== Built-in self-check =="
  moon run cmd/main --target native -- --self-test | Out-Host
  Assert-LastExit "built-in self-check"

  Write-Host "== Invalid CLI arguments =="
  moon run cmd/main --target native -- --definitely-invalid 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) {
    throw "Invalid CLI option must return a non-zero exit code"
  }

  $Package = Get-ChildItem "_build/publish/Ljh684-moonarchive_guard-*.zip" |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
  if ($null -eq $Package) {
    throw "Package artifact was not created"
  }

  Write-Host ""
  Write-Host "ACCEPTANCE PASSED"
  Write-Host "Package: $($Package.FullName)"
}
finally {
  Pop-Location
}
