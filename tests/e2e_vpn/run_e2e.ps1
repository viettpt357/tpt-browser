param(
    [ValidateSet("1", "2", "3", "4", "all", "self-check")]
    [string]$Tier = "all",
    [string]$Binary = "",
    [switch]$Offline,
    [switch]$VerboseOutput
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Runner = Join-Path $ScriptDir "run_e2e.py"

$ArgsList = @($Runner, "--tier=$Tier")
if ($Binary -ne "") {
    $ArgsList += "--binary"
    $ArgsList += $Binary
}
if ($Offline) {
    $ArgsList += "--offline"
}
if ($VerboseOutput) {
    $ArgsList += "-v"
}

& python @ArgsList
if (-not $?) { exit 1 }
exit $LASTEXITCODE
