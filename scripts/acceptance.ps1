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

  Write-Host "== Effective policy snapshot =="
  $policyJson = moon run cmd/main --target native -- --show-policy --policy policies/strict.json --max-entries 123 --max-depth 0 | Out-String
  Assert-LastExit "effective policy snapshot"
  $effectivePolicy = $policyJson | ConvertFrom-Json
  if ($effectivePolicy.schema -ne "moonarchive-guard/v1" -or $effectivePolicy.max_entries -ne 123 -or $effectivePolicy.max_nested_depth -ne 0) {
    throw "Effective policy snapshot did not reflect merged defaults and CLI overrides"
  }

  Write-Host "== Policy diff =="
  $samePolicyJson = moon run cmd/main --target native -- --diff-policy policies/strict.json policies/strict.json --json | Out-String
  Assert-LastExit "identical policy diff"
  $samePolicyDiff = $samePolicyJson | ConvertFrom-Json
  if ($samePolicyDiff.loosened -ne $false -or $samePolicyDiff.loosened_count -ne 0 -or $samePolicyDiff.unchanged_count -ne 17) {
    throw "Identical policies must produce an unchanged diff"
  }
  '{"schema":"moonarchive-guard/v1"}' | Set-Content -LiteralPath "_build/policy-diff-before.json" -Encoding utf8
  '{"schema":"moonarchive-guard/v1","max_entries":10001}' | Set-Content -LiteralPath "_build/policy-diff-after.json" -Encoding utf8
  $previousErrorActionPreference = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $looserPolicyJson = moon run cmd/main --target native -- --diff-policy _build/policy-diff-before.json _build/policy-diff-after.json --json | Out-String
  $looserPolicyExit = $LASTEXITCODE
  $ErrorActionPreference = $previousErrorActionPreference
  if ($looserPolicyExit -ne 4) {
    throw "Loosened policy diff must return exit code 4"
  }
  $looserPolicyDiff = $looserPolicyJson | ConvertFrom-Json
  if ($looserPolicyDiff.loosened -ne $true -or $looserPolicyDiff.loosened_count -ne 1) {
    throw "Loosened policy diff did not report the relaxed limit"
  }

  Write-Host "== Invalid CLI arguments =="
  $previousErrorActionPreference = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  moon run cmd/main --target native -- --definitely-invalid 2>&1 | Out-Null
  $invalidOptionExit = $LASTEXITCODE
  moon run cmd/main --target native -- nonexistent.zip --strict --write-baseline _build/not-written.json 2>&1 | Out-Null
  $conflictingBaselineExit = $LASTEXITCODE
  moon run cmd/main --target native -- nonexistent.zip --baseline _build/missing-baseline.json 2>&1 | Out-Null
  $missingBaselineExit = $LASTEXITCODE
  moon run cmd/main --target native -- --show-policy --max-entries 100 --max-total-entries 10 2>&1 | Out-Null
  $invalidPolicyExit = $LASTEXITCODE
  $ErrorActionPreference = $previousErrorActionPreference
  if ($invalidOptionExit -eq 0) {
    throw "Invalid CLI option must return a non-zero exit code"
  }
  if ($conflictingBaselineExit -eq 0) {
    throw "--write-baseline with --strict must return a non-zero exit code"
  }
  if ($missingBaselineExit -eq 0) {
    throw "Missing baseline file must return a non-zero exit code"
  }
  if ($invalidPolicyExit -eq 0) {
    throw "Invalid CLI policy combination must return a non-zero exit code"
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
