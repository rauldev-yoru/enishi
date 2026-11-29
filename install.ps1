# enishi installer for Windows (x86_64). In PowerShell (no admin needed):
#   irm https://raw.githubusercontent.com/rauldev-yoru/enishi/main/install.ps1 | iex
# From cmd:  powershell -NoProfile -c "irm https://raw.githubusercontent.com/rauldev-yoru/enishi/main/install.ps1 | iex"
# Env: $env:ENISHI_VERSION = 'v0.1.0' to pin a release (default: newest, pre-releases included).
#      $env:ENISHI_INSTALL_ARGS = '--no-firewall' to pass extra args to `enishi install`.
# Trust: both binaries (enishi.exe, the CLI; enishiw.exe, the windowless daemon) are checked
# against SHA256SUMS and downloaded with their minisign signatures, which `enishi install`
# verifies with the release key compiled into it (key + file name + version). PowerShell has
# no minisign: trust in this FIRST download rests on GitHub + TLS (a tampered binary could
# skip its own check); every later `enishi update` verifies signatures before installing.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $repo  = 'rauldev-yoru/enishi'
    $asset = 'enishi-x86_64-pc-windows-msvc.exe'

    if (-not [Environment]::Is64BitOperatingSystem) { throw 'enishi: only x86_64 Windows is supported for now' }

    $tag = $env:ENISHI_VERSION
    if (-not $tag) {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases?per_page=1" -Headers @{ 'User-Agent' = 'enishi-install' }
        $tag = @($rel)[0].tag_name
        if (-not $tag) { throw "enishi: could not find a release of $repo" }
    }
    $base = "https://github.com/$repo/releases/download/$tag"
    Write-Host "enishi-install: installing enishi $tag"

    $dir = Join-Path $env:TEMP ("enishi-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $assets = @($asset, 'enishiw-x86_64-pc-windows-msvc.exe')
        $sums = Join-Path $dir 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
        foreach ($a in $assets) {
            $file = Join-Path $dir $a
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$a" -OutFile $file
            } catch {
                # Releases before v0.1.3 had no enishiw asset (install made it locally).
                if ($a -ne $asset -and $env:ENISHI_VERSION) { continue }
                throw
            }
            $line = Get-Content $sums | Where-Object { $_ -match " \*?$([regex]::Escape($a))$" } | Select-Object -First 1
            if (-not $line) { throw "enishi: $a not listed in SHA256SUMS" }
            $want = ($line -split '\s+')[0].ToLower()
            $got  = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
            if ($want -ne $got) { throw "enishi: checksum mismatch for $a" }
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$a.minisig" -OutFile "$file.minisig"
            } catch {
                if ($env:ENISHI_VERSION) { Write-Host "enishi-install: warning: $tag has no signature for $a (releases before v0.1.3 were unsigned)" }
                else { throw "enishi: no signature for $a in $tag" }
            }
        }
        Write-Host 'enishi-install: checksums ok (signatures are verified by enishi install)'
        $exe = Join-Path $dir $asset
        $extra = @()
        if ($env:ENISHI_INSTALL_ARGS) { $extra = $env:ENISHI_INSTALL_ARGS -split '\s+' }
        & $exe install @extra
        if ($LASTEXITCODE -ne 0) { throw "enishi install failed (exit $LASTEXITCODE)" }
    } finally {
        Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    }
}
