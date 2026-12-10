$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $repoRoot

try {
    $llvmBin = Join-Path $env:LOCALAPPDATA "Programs\llvm-mingw\bin"
    if (Test-Path $llvmBin) {
        $env:PATH = "$llvmBin;" + (($env:PATH -split ';' | Where-Object { $_ -and $_ -notlike 'F:\*' }) -join ';')
    }
    if (-not $env:RUSTUP_TOOLCHAIN) {
        $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnullvm"
    }

    $hostLine = (& rustc -vV) | Where-Object { $_ -like "host:*" } | Select-Object -First 1
    $targetTriple = ($hostLine -replace '^host:\s*', '').Trim()
    if (-not $targetTriple) {
        throw "Failed to determine active rustc host target triple."
    }

    Write-Host "[1/4] Building release daemon & VPS chaff stripper ($env:RUSTUP_TOOLCHAIN / $targetTriple)..."
    cargo build --release -p noisy-crap-daemon --bin noisy-crap-daemon
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo release build failed for noisy-crap-daemon."
    }
    cargo build --release -p noisy-crap-vps-stripper
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo release build failed for noisy-crap-vps-stripper."
    }

    Write-Host "[2/4] Staging daemon sidecar binary for Tauri..."
    $binDir = Join-Path $repoRoot "apps\desktop\src-tauri\binaries"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $daemonExe = Join-Path $repoRoot "target\release\noisy-crap-daemon.exe"
    $sidecarDest = Join-Path $binDir "noisy-crap-daemon-$targetTriple.exe"
    Copy-Item -Force $daemonExe $sidecarDest

    Write-Host "[3/4] Building desktop frontend bundle..."
    Push-Location (Join-Path $repoRoot "apps\desktop")
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) {
            throw "Frontend npm run build failed."
        }

        Write-Host "[4/4] Building Tauri Windows installer bundle (NSIS/MSI)..."
        npx tauri build --config src-tauri/tauri.windows-release.json --bundles nsis,msi
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "MSI + NSIS bundle exited with code $LASTEXITCODE; retrying NSIS-only bundle..."
            npx tauri build --config src-tauri/tauri.windows-release.json --bundles nsis
            if ($LASTEXITCODE -ne 0) {
                throw "Tauri Windows bundle build failed."
            }
        }
    }
    finally {
        Pop-Location
    }

    $bundleRoot = Join-Path $repoRoot "target\release\bundle"
    if (Test-Path $bundleRoot) {
        Write-Host "Generated bundle artifacts:"
        Get-ChildItem -Path $bundleRoot -Recurse -File | ForEach-Object {
            Write-Host (" - {0} ({1} bytes)" -f $_.FullName, $_.Length)
        }
    }
}
finally {
    Pop-Location
}
