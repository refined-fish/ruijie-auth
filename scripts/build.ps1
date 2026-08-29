[CmdletBinding()]
param(
    [string]$Version = "dev",
    [string]$Commit = "unknown",
    [string]$BuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$outputRoot = Join-Path $projectRoot "dist"
$cacheRoot = Join-Path $projectRoot ".tmp\go-cache"
$ldflags = "-s -w -X main.version=$Version -X main.commit=$Commit -X main.date=$BuildDate"
$targets = @(
    @{ GOOS = "windows"; GOARCH = "amd64"; File = "ruijie-auth-windows-amd64.exe" },
    @{ GOOS = "linux"; GOARCH = "amd64"; File = "ruijie-auth-linux-amd64" },
    @{ GOOS = "linux"; GOARCH = "arm64"; File = "ruijie-auth-linux-arm64" }
)

New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null
New-Item -ItemType Directory -Force -Path $cacheRoot | Out-Null
Push-Location $projectRoot
try {
    foreach ($target in $targets) {
        $env:CGO_ENABLED = "0"
		$env:GOCACHE = $cacheRoot
		$env:GOTELEMETRY = "off"
        $env:GOOS = $target.GOOS
        $env:GOARCH = $target.GOARCH
        $output = Join-Path $outputRoot $target.File
        go build -buildvcs=false -trimpath -ldflags $ldflags -o $output ./cmd/ruijie-auth
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $($target.GOOS)/$($target.GOARCH)"
        }
    }
}
finally {
    Pop-Location
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
	Remove-Item Env:GOCACHE -ErrorAction SilentlyContinue
	Remove-Item Env:GOTELEMETRY -ErrorAction SilentlyContinue
}

Get-ChildItem -LiteralPath $outputRoot | Select-Object Name, Length
