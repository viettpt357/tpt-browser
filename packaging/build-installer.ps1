param(
    [string]$ExePath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$RepoRoot = Split-Path -Parent $PSScriptRoot

$cargoToml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
    $Version = $Matches[1]
} else {
    throw "Could not read version from Cargo.toml"
}

if (-not $ExePath) {
    $distExe = Join-Path $RepoRoot "dist\tpt-browser.exe"
    $releaseExe = Join-Path $RepoRoot "target\release\tpt-browser.exe"
    if (Test-Path -LiteralPath $distExe -PathType Leaf) {
        $ExePath = $distExe
    } elseif (Test-Path -LiteralPath $releaseExe -PathType Leaf) {
        $ExePath = $releaseExe
    } else {
        throw "Could not find release tpt-browser.exe in dist\ or target\release\. Run scripts\release.ps1 or cargo build --release first."
    }
}
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path

$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if (-not $objdump) {
    throw "objdump not found in PATH. Install MinGW-w64 binutils so PE imports and Load Configuration hardening are verified."
}
$raw = & $objdump.Source -p $ExePath
if ($LASTEXITCODE -ne 0) {
    throw "objdump failed inspecting $ExePath (exit $LASTEXITCODE)"
}
$imports = $raw | Select-String -Pattern "DLL Name:"
if (-not $imports) {
    throw "objdump returned no DLL imports for $ExePath"
}
if ($imports -match "WebView2Loader") {
    throw "Unexpected dynamic WebView2Loader import found in $ExePath!"
}
$loadCfg = $raw | Select-String -Pattern "Entry a\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+Load Configuration Directory"
if (-not $loadCfg -or $loadCfg.Line -match "Entry a\s+0+\s+0+") {
    throw "$ExePath is missing PE Load Configuration Directory (DependentLoadFlags hardening)!"
}

$isccCmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
$iscc = if ($isccCmd) { $isccCmd.Source } else { $null }
if (-not $iscc) {
    $iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install it with: winget install JRSoftware.InnoSetup"
}

$OutputDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

& $iscc "/DAppVersion=$Version" "/DSourceExe=$ExePath" "/DOutputDir=$OutputDir" (Join-Path $PSScriptRoot "tpt-browser.iss")
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$setupExe = Join-Path $OutputDir "tpt-browser-setup-v$Version.exe"
$setupName = Split-Path -Leaf $setupExe
$hash = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$setupExe.sha256", "$hash  $setupName`n", [System.Text.UTF8Encoding]::new($false))
Write-Output "Built installer: $setupExe"
Write-Output "SHA-256: $setupExe.sha256"
