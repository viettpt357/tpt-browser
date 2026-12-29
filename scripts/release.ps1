<#
.SYNOPSIS
    Builds path-remapped release binaries (tpt-browser.exe and tpt-vpn.exe) and generates
    .sha256 and .sig files for both using an external ECDSA P-256 private key.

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

$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if (-not $objdump) {
    throw "objdump not found in PATH. Install MinGW-w64 binutils so PE imports and Load Configuration hardening are verified."
}

# Verify the signing key is ECDSA P-256 and matches RELEASE_SIGNING_PUBLIC_KEY_HEX in src/updater.rs before building.
$updaterRsPath = Join-Path $repoRoot "src\updater.rs"
$updaterRs = Get-Content -LiteralPath $updaterRsPath -Raw
$keyMatch = [regex]::Match($updaterRs, 'pub const RELEASE_SIGNING_PUBLIC_KEY_HEX:\s*&str\s*=\s*"([^"]*)";')
if (-not $keyMatch.Success) {
    throw "Could not locate RELEASE_SIGNING_PUBLIC_KEY_HEX in $updaterRsPath"
}
$embeddedPubHex = ($keyMatch.Groups[1].Value -replace '\s+', '').ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($embeddedPubHex)) {
    throw "RELEASE_SIGNING_PUBLIC_KEY_HEX in src/updater.rs is empty. Embed the 130-hex-char uncompressed ECDSA P-256 public key before building a release."
}

$tmpPubDer = Join-Path $env:TEMP ("tpt_pub_spki_" + [guid]::NewGuid().ToString("N") + ".der")
try {
    & $openssl.Source pkey -in $resolvedKey -pubout -outform DER -out $tmpPubDer
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to extract public key DER from $resolvedKey"
    }
    $spkiBytes = [System.IO.File]::ReadAllBytes($tmpPubDer)
} finally {
    Remove-Item -LiteralPath $tmpPubDer -Force -ErrorAction SilentlyContinue
}
$spkiHex = ([System.BitConverter]::ToString($spkiBytes) -replace '-', '').ToLowerInvariant()
# Standard ASN.1 SubjectPublicKeyInfo prefix for ECDSA P-256 (prime256v1) uncompressed 65-byte point.
$p256SpkiPrefix = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
if ($spkiBytes.Length -ne 91 -or -not $spkiHex.StartsWith($p256SpkiPrefix)) {
    throw "Signing key is not an uncompressed ECDSA P-256 (prime256v1) key."
}
$derivedPubHex = $spkiHex.Substring($p256SpkiPrefix.Length)
if ($derivedPubHex.Length -ne 130 -or -not $derivedPubHex.StartsWith("04")) {
    throw "Derived ECDSA P-256 public key has unexpected format."
}
if ($derivedPubHex -ne $embeddedPubHex) {
    throw "Signing key public key ($derivedPubHex) does not match RELEASE_SIGNING_PUBLIC_KEY_HEX in src/updater.rs ($embeddedPubHex)."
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
$prevEncodedRustFlags = $env:CARGO_ENCODED_RUSTFLAGS
$prevRustFlags = $env:RUSTFLAGS
$encodedParts = @()
if (-not [string]::IsNullOrEmpty($prevEncodedRustFlags)) {
    $encodedParts += $prevEncodedRustFlags.Split([char]0x1f) | Where-Object { $_ -ne "" }
} elseif (-not [string]::IsNullOrWhiteSpace($prevRustFlags)) {
    $encodedParts += $prevRustFlags.Split([char[]]@(' ', "`t", "`r", "`n"), [StringSplitOptions]::RemoveEmptyEntries)
}
$encodedParts += $remapFlags
$env:RUSTFLAGS = $null
$env:CARGO_ENCODED_RUSTFLAGS = $encodedParts -join [char]0x1f

$toolchain = if ($env:RUSTUP_TOOLCHAIN) { $env:RUSTUP_TOOLCHAIN } else { "1.100.0-x86_64-pc-windows-gnu" }

try {
    Write-Host "Building release binaries (tpt-browser + tpt-vpn) with remapped paths (toolchain: $toolchain)..."
    Push-Location $repoRoot
    try {
        & cargo "+$toolchain" build --workspace --locked --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo +$toolchain build --workspace --locked --release failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedRustFlags
    $env:RUSTFLAGS = $prevRustFlags
}

$builtExe = Join-Path $repoRoot "target\release\tpt-browser.exe"
if (-not (Test-Path -LiteralPath $builtExe -PathType Leaf)) {
    throw "Expected release binary not found at $builtExe"
}

$builtVpnExe = Join-Path $repoRoot "target\release\tpt-vpn.exe"
if (-not (Test-Path -LiteralPath $builtVpnExe -PathType Leaf)) {
    throw "Expected VPN add-on release binary not found at $builtVpnExe"
}

function Assert-HardenedReleaseBinary {
    param(
        [string]$ExePath,
        [bool]$ForbidWebView2Loader
    )
    $pe = & $objdump.Source -p $ExePath
    if ($LASTEXITCODE -ne 0) {
        throw "objdump failed inspecting $ExePath"
    }
    $imports = $pe | Select-String -Pattern "DLL Name:"
    if (-not $imports) {
        throw "objdump returned no DLL imports for $ExePath"
    }
    if ($ForbidWebView2Loader -and ($imports -match "WebView2Loader")) {
        throw "Unexpected dynamic WebView2Loader import found in $ExePath!"
    }
    $loadCfg = $pe | Select-String -Pattern "Entry a\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+Load Configuration Directory"
    if (-not $loadCfg -or $loadCfg.Line -match "Entry a\s+0+\s+0+") {
        throw "$ExePath is missing PE Load Configuration Directory (DependentLoadFlags hardening)!"
    }
    if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
        $bytes = [System.IO.File]::ReadAllBytes($ExePath)
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        if ($ascii.IndexOf($userProfile, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "Local user profile path ($userProfile) was found in $ExePath!"
        }
    }
}

# Verify standalone WebView2Loader static shim, PE Load Configuration Directory (DLL-planting hardening),
# and absence of local user profile paths for both release binaries.
Assert-HardenedReleaseBinary -ExePath $builtExe -ForbidWebView2Loader $true
Assert-HardenedReleaseBinary -ExePath $builtVpnExe -ForbidWebView2Loader $false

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

$distVpnExe = Join-Path $outPath "tpt-vpn.exe"
$distVpnSha = Join-Path $outPath "tpt-vpn.exe.sha256"
$distVpnSig = Join-Path $outPath "tpt-vpn.exe.sig"

Copy-Item -LiteralPath $builtVpnExe -Destination $distVpnExe -Force
$vpnHashHex = (Get-FileHash -LiteralPath $distVpnExe -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($distVpnSha, "$vpnHashHex  tpt-vpn.exe`n", [System.Text.UTF8Encoding]::new($false))

& $openssl.Source dgst -sha256 -sign $resolvedKey -out $distVpnSig $distVpnExe
if ($LASTEXITCODE -ne 0) {
    throw "OpenSSL signing of tpt-vpn.exe failed (exit $LASTEXITCODE)"
}

# Verify both generated signatures against the public key derived from the signing key.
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
    & $openssl.Source dgst -sha256 -verify $tmpPub -signature $distVpnSig $distVpnExe
    if ($LASTEXITCODE -ne 0) {
        throw "Generated tpt-vpn.exe signature failed self-verification!"
    }
} finally {
    Remove-Item -LiteralPath $tmpPub -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Release artifacts ready in ${outPath}:"
Write-Host "  - tpt-browser.exe        ($hashHex)"
Write-Host "  - tpt-browser.exe.sha256"
Write-Host "  - tpt-browser.exe.sig    (verified)"
Write-Host "  - tpt-vpn.exe            ($vpnHashHex)"
Write-Host "  - tpt-vpn.exe.sha256"
Write-Host "  - tpt-vpn.exe.sig        (verified)"
