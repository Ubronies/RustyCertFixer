# Builds dist\rcf.exe, signs it (ed25519) and checks the signature with the public key embedded in the program.
# With -Publish also creates GitHub release v<version> (version from Cargo.toml) with rcf.exe and rcf.exe.sig.
# Private key: %USERPROFILE%\.rcf-release\release.key (outside the repo, never copy it).
# ASCII only on purpose: Windows PowerShell 5.1 reads BOM-less UTF-8 as ANSI.
# Run:  powershell -ExecutionPolicy Bypass -File scripts\release.ps1 [-Publish]
param([switch]$Publish)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
    $key = Join-Path $env:USERPROFILE '.rcf-release\release.key'
    if (-not (Test-Path $key)) { throw "no signing key: $key (cargo run --example sign -- keygen <path>)" }
    # The signed build must match a commit: no uncommitted changes.
    if (git status --porcelain) { throw "working tree is dirty: commit first" }
    $head = (git rev-parse HEAD).Trim()
    if ($Publish -and -not (git branch -r --contains $head)) { throw "HEAD $head is not on origin: push first" }
    # Installed copies update themselves: never publish a build whose tests fail.
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "tests failed ($LASTEXITCODE)" }
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
    $dist = Join-Path $root 'dist'
    New-Item -ItemType Directory -Force $dist | Out-Null
    $exe = Join-Path $dist 'rcf.exe'
    Copy-Item (Join-Path $target 'release\rcf.exe') $exe -Force
    cargo run -q --example sign -- sign $key $exe $version
    if ($LASTEXITCODE -ne 0) { throw "signing failed ($LASTEXITCODE)" }
    cargo run -q --example sign -- verify $exe "$exe.sig" $version
    if ($LASTEXITCODE -ne 0) { throw "signature does not match the embedded PUBKEY ($LASTEXITCODE)" }
    $mb = [math]::Round((Get-Item $exe).Length / 1MB, 1)
    Write-Host "Built and signed: $exe ($mb MB), version $version" -ForegroundColor Green

    if ($Publish) {
        # PowerShell 5.1 with 'Stop' turns gh's stderr ("release not found") into an exception.
        $ErrorActionPreference = 'Continue'
        gh release view "v$version" --repo Ubronies/RustyCertFixer *> $null
        $exists = $LASTEXITCODE -eq 0
        $ErrorActionPreference = 'Stop'
        if ($exists) { throw "Release v$version already exists: bump version in Cargo.toml" }
        gh release create "v$version" $exe "$exe.sig" --repo Ubronies/RustyCertFixer --target $head --title "RCF $version" --generate-notes
        if ($LASTEXITCODE -ne 0) { throw "gh release create failed ($LASTEXITCODE)" }
        Write-Host "Published v$version" -ForegroundColor Green
    }
} finally {
    Pop-Location
}
