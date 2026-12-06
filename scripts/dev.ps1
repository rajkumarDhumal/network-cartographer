# Network Cartographer dev helper (plan v1.1): one place for the toolchain environment.
#
#   .\scripts\dev.ps1 env        # print the environment it sets (default)
#   .\scripts\dev.ps1 build      # cargo build (server) + npm build (web)
#   .\scripts\dev.ps1 test       # cargo test (workspace, without the slow nc-graph oracle suite) + vitest
#   .\scripts\dev.ps1 run        # build, then start nc-server on http://127.0.0.1:7878
#   .\scripts\dev.ps1 api        # regenerate web/src/api/schema.d.ts (server must be running)
param([ValidateSet('env', 'build', 'test', 'run', 'api')][string]$Task = 'env')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Machine + user PATH (shells started by tools may miss npm), plus cargo.
$env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User') + ";$env:USERPROFILE\.cargo\bin"
# The `pcap` crate links wpcap.lib at build time (ADR 0005): point LIB at the Npcap SDK if present.
$sdk = if ($env:NPCAP_SDK) { $env:NPCAP_SDK } else { Join-Path (Split-Path -Parent $root) 'tools\npcap-sdk' }
$sdkLib = Join-Path $sdk 'Lib\x64'
if (Test-Path $sdkLib) { $env:LIB = "$sdkLib;$env:LIB" } else { Write-Warning "Npcap SDK not found at $sdkLib (set NPCAP_SDK). Capture code will not link." }

function Invoke-Checked([scriptblock]$b) { & $b; if ($LASTEXITCODE -ne 0) { throw "failed (exit $LASTEXITCODE)" } }

Push-Location $root
try {
    switch ($Task) {
        'env' {
            "cargo: $((Get-Command cargo -ErrorAction SilentlyContinue).Source)"
            "npm:   $((Get-Command npm -ErrorAction SilentlyContinue).Source)"
            "LIB:   $env:LIB"
        }
        'build' {
            Invoke-Checked { cargo build -p nc-server }
            Push-Location web; try { Invoke-Checked { npm run build } } finally { Pop-Location }
        }
        'test' {
            Invoke-Checked { cargo test --workspace --exclude nc-graph }
            Push-Location web; try { Invoke-Checked { npm test -- --run } } finally { Pop-Location }
        }
        'run' {
            Invoke-Checked { cargo build -p nc-server }
            if (-not (Test-Path web\dist\index.html)) { Push-Location web; try { Invoke-Checked { npm run build } } finally { Pop-Location } }
            & .\target\debug\nc-server.exe
        }
        'api' {
            Push-Location web; try { Invoke-Checked { npm run gen:api } } finally { Pop-Location }
        }
    }
} finally { Pop-Location }
