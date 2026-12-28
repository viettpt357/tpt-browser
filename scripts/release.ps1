<#
.SYNOPSIS
    Builds a path-remapped release binary of tpt-browser.exe and generates
    tpt-browser.exe.sha256 and tpt-browser.exe.sig using an external ECDSA P-256 private key.

.EXAMPLE
    .\scripts\release.ps1 -SigningKeyPath "D:\keys\tpt-release-signing.key"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SigningKeyPath = $env:TPT_SIGNING_KEY_PATH,

    [Parameter(Mandatory = $false)]
    [string]$OutDir = "dist"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path.TrimEnd('\', '/')

if ([string]::IsNullOrWhiteSpace($SigningKeyPath)) {
    throw "Signing key path is required. Pass -SigningKeyPath <path-outside-repo> or set TPT_SIGNING_KEY_PATH."
}
if (-not (Test-Path -LiteralPath $SigningKeyPath -PathType Leaf)) {
    throw "Signing key file not found: $SigningKeyPath"
}

$resolvedKey = (Resolve-Path -LiteralPath $SigningKeyPath).Path
$repoPrefix = "$repoRoot\"
if ($resolvedKey.StartsWith($repoPrefix, [System.StringComparison]::OrdinalIgnoreCase) `
    -or $resolvedKey.Equals($repoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to use a signing key stored inside the repository ($resolvedKey). Move the private key outside the repo."
}

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    throw "openssl not found in PATH. Install OpenSSL or add it to PATH before signing a release."
}

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$userProfile = $env:USERPROFILE
$remapFlags = @(
    "--remap-path-prefix=$repoRoot=/src",
    "--remap-path-prefix=$cargoHome=/cargo"
)
if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
    $remapFlags += "--remap-path-prefix=$userProfile=/home"
}
$prevRustFlags = $env:RUSTFLAGS
$env:RUSTFLAGS = if ([string]::IsNullOrWhiteSpace($prevRustFlags)) {
    $remapFlags -join " "
} else {
    "$prevRustFlags $($remapFlags -join ' ')"
}

$toolchain = if ($env:RUSTUP_TOOLCHAIN) { $env:RUSTUP_TOOLCHAIN } else { "1.100.0-x86_64-pc-windows-gnu" }

try {
    Write-Host "Building release binary with remapped paths (toolchain: $toolchain)..."
    Push-Location $repoRoot
    try {
        & cargo "+$toolchain" build --locked --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo +$toolchain build --locked --release failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
} finally {
    $env:RUSTFLAGS = $prevRustFlags
}

$builtExe = Join-Path $repoRoot "target\release\tpt-browser.exe"
if (-not (Test-Path -LiteralPath $builtExe -PathType Leaf)) {
    throw "Expected release binary not found at $builtExe"
}

# Verify standalone WebView2Loader static shim and PE Load Configuration Directory (DLL-planting hardening).
$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if ($objdump) {
    $pe = & $objdump.Source -p $builtExe
    if ($LASTEXITCODE -ne 0) {
        throw "objdump failed inspecting $builtExe"
    }
    $imports = $pe | Select-String -Pattern "DLL Name:"
    if ($imports -match "WebView2Loader") {
        throw "Unexpected dynamic WebView2Loader import found in release binary!"
    }
    $loadCfg = $pe | Select-String -Pattern "Entry a\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+Load Configuration Directory"
    if (-not $loadCfg -or $loadCfg.Line -match "Entry a\s+0+\s+0+") {
        throw "Release binary is missing PE Load Configuration Directory (DependentLoadFlags hardening)!"
    }
}

# Sanity-check that the local user profile path was not embedded in the binary.
if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
    $bytes = [System.IO.File]::ReadAllBytes($builtExe)
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($ascii.IndexOf($userProfile, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "Local user profile path ($userProfile) was found in the release binary!"
    }
}

$outPath = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $repoRoot $OutDir }
New-Item -ItemType Directory -Path $outPath -Force | Out-Null

$distExe = Join-Path $outPath "tpt-browser.exe"
$distSha = Join-Path $outPath "tpt-browser.exe.sha256"
$distSig = Join-Path $outPath "tpt-browser.exe.sig"

Copy-Item -LiteralPath $builtExe -Destination $distExe -Force

$hashHex = (Get-FileHash -LiteralPath $distExe -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($distSha, "$hashHex  tpt-browser.exe`n", [System.Text.UTF8Encoding]::new($false))

& $openssl.Source dgst -sha256 -sign $resolvedKey -out $distSig $distExe
if ($LASTEXITCODE -ne 0) {
    throw "OpenSSL signing failed (exit $LASTEXITCODE)"
}

# Verify the generated signature against the public key derived from the signing key.
$tmpPub = Join-Path $env:TEMP ("tpt_pub_verify_" + [guid]::NewGuid().ToString("N") + ".pem")
try {
    & $openssl.Source pkey -in $resolvedKey -pubout -out $tmpPub
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to derive public key for verification"
    }
    & $openssl.Source dgst -sha256 -verify $tmpPub -signature $distSig $distExe
    if ($LASTEXITCODE -ne 0) {
        throw "Generated signature failed self-verification!"
    }
} finally {
    Remove-Item -LiteralPath $tmpPub -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Release artifacts ready in ${outPath}:"
Write-Host "  - tpt-browser.exe        ($hashHex)"
Write-Host "  - tpt-browser.exe.sha256"
Write-Host "  - tpt-browser.exe.sig    (verified)"
