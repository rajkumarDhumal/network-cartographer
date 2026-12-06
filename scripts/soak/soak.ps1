# Network Cartographer soak test (Phase 13, reliability).
#
# Samples the nc-server process (working set, private bytes, handles, threads, CPU seconds) every
# -SampleSeconds into a CSV and hits a set of read-only GET endpoints every -HitSeconds. Endpoint latency and
# failures go into a second CSV next to the first one. Nothing is POSTed, so the server's behaviour is
# exactly what the owner left running (presence monitor / capture on or off).
#
#   # 24 h, against the running server (default):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\soak\soak.ps1
#   # accelerated: 45 min, endpoints every 5 s
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\soak\soak.ps1 -DurationMinutes 45 -HitSeconds 5
#   # start target\debug\nc-server.exe first when it is not running
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\soak\soak.ps1 -StartServer
#   # summarise an existing CSV (slopes per hour, first/last, max)
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\soak\soak.ps1 -Analyze scripts\soak\results\soak-....csv
#
# The API token is read from config\dev-token and never printed or written anywhere.
param(
    [int]$DurationMinutes = 1440,
    [int]$SampleSeconds = 60,
    [int]$HitSeconds = 60,
    [string]$BaseUrl = 'http://127.0.0.1:7878',
    [string]$OutDir = '',
    [switch]$StartServer,
    [string]$Analyze = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'results' }

function Get-Slope([double[]]$x, [double[]]$y) {
    $n = $x.Count
    if ($n -lt 2) { return 0.0 }
    $mx = ($x | Measure-Object -Average).Average
    $my = ($y | Measure-Object -Average).Average
    $num = 0.0; $den = 0.0
    for ($i = 0; $i -lt $n; $i++) { $num += ($x[$i] - $mx) * ($y[$i] - $my); $den += ($x[$i] - $mx) * ($x[$i] - $mx) }
    if ($den -eq 0) { return 0.0 }
    return $num / $den
}

function Show-Analysis([string]$csv) {
    $rows = @(Import-Csv $csv)
    if ($rows.Count -lt 2) { "not enough samples in $csv"; return }
    $t0 = [datetime]::Parse($rows[0].utc)
    $hours = [double[]]($rows | ForEach-Object { ([datetime]::Parse($_.utc) - $t0).TotalHours })
    # Skip the first 10 % (warm-up: caches, first detector pass) for the steady-state slope.
    $skip = [math]::Floor($rows.Count / 10)
    "samples: $($rows.Count) over {0:N2} h ({1})" -f $hours[-1], $csv
    foreach ($col in 'working_set_mb', 'private_mb', 'handles', 'threads') {
        $y = [double[]]($rows | ForEach-Object { [double]$_.$col })
        $all = Get-Slope $hours $y
        $hs = $hours[$skip..($hours.Count - 1)]; $ys = $y[$skip..($y.Count - 1)]
        $steady = Get-Slope $hs $ys
        $max = ($y | Measure-Object -Maximum).Maximum
        "{0,-15} first {1,9:N1}  last {2,9:N1}  max {3,9:N1}  slope {4,8:N2}/h  steady-state slope {5,8:N2}/h" -f $col, $y[0], $y[-1], $max, $all, $steady
    }
    $cpu = [double[]]($rows | ForEach-Object { [double]$_.cpu_s })
    "cpu             {0:N1} s over {1:N2} h = {2:N2} % of one core" -f ($cpu[-1] - $cpu[0]), $hours[-1], (100 * ($cpu[-1] - $cpu[0]) / [math]::Max(1, $hours[-1] * 3600))
    $hits = $csv -replace '\.csv$', '-http.csv'
    if (Test-Path $hits) {
        $h = @(Import-Csv $hits)
        $bad = @($h | Where-Object { $_.status -ne '200' -and $_.status -ne '404' })
        "http            {0} requests, {1} failures (non-200/404)" -f $h.Count, $bad.Count
        $h | Group-Object endpoint | ForEach-Object {
            $ms = [double[]]($_.Group | ForEach-Object { [double]$_.ms }) | Sort-Object
            "  {0,-40} n {1,5}  p50 {2,7:N0} ms  p95 {3,7:N0} ms  max {4,7:N0} ms" -f $_.Name, $ms.Count, $ms[[math]::Floor($ms.Count * 0.5)], $ms[[math]::Min($ms.Count - 1, [math]::Floor($ms.Count * 0.95))], $ms[-1]
        }
    }
}

if ($Analyze) { Show-Analysis $Analyze; return }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$csv = Join-Path $OutDir "soak-$stamp.csv"
$httpCsv = Join-Path $OutDir "soak-$stamp-http.csv"
$log = Join-Path $OutDir "soak-$stamp.log"
function Write-Log([string]$m) { $line = "$((Get-Date).ToString('s')) $m"; Add-Content -Path $log -Value $line; $line }

$token = (Get-Content (Join-Path $root 'config\dev-token') -Raw).Trim()
$headers = @{ Authorization = "Bearer $token" }

$proc = Get-Process nc-server -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $proc -and $StartServer) {
    $exe = Join-Path $root 'target\debug\nc-server.exe'
    $proc = Start-Process -FilePath $exe -WorkingDirectory $root -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $OutDir "server-$stamp.log") -RedirectStandardError (Join-Path $OutDir "server-$stamp.err")
    Write-Log "started nc-server pid $($proc.Id)"
    Start-Sleep 15
}
if (-not $proc) { throw 'nc-server is not running (use -StartServer)' }
$serverPid = $proc.Id
Write-Log "soak: pid $serverPid, $DurationMinutes min, sample every $SampleSeconds s, endpoints every $HitSeconds s -> $csv"

# Read-only endpoints. Network-scoped ones fall back to the latest network server-side.
$endpoints = @(
    '/api/v1/system/status', '/api/v1/system/capabilities', '/api/v1/sessions/current', '/api/v1/networks', '/api/v1/devices',
    '/api/v1/graph', '/api/v1/settings', '/api/v1/capture/status', '/api/v1/presence/status', '/api/v1/presence?hours=1',
    '/api/v1/traffic?minutes=30', '/api/v1/traffic/dns?minutes=30', '/api/v1/findings', '/api/v1/coverage', '/api/v1/inference',
    '/api/v1/timeseries/series', '/api/v1/changes?hours=24', '/api/v1/lan?hours=1', '/api/v1/enterprise/status', '/api/v1/lab/presets'
)

'utc,pid,working_set_mb,private_mb,handles,threads,cpu_s' | Set-Content -Path $csv -Encoding ascii
'utc,endpoint,status,ms' | Set-Content -Path $httpCsv -Encoding ascii

$end = (Get-Date).AddMinutes($DurationMinutes)
$nextSample = Get-Date
$nextHit = Get-Date
while ((Get-Date) -lt $end) {
    $now = Get-Date
    if ($now -ge $nextSample) {
        $nextSample = $now.AddSeconds($SampleSeconds)
        $p = Get-Process -Id $serverPid -ErrorAction SilentlyContinue
        if (-not $p) {
            Write-Log "nc-server pid $serverPid is gone"
            $p = Get-Process nc-server -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $p) { Start-Sleep 5; continue }
            $serverPid = $p.Id
            Write-Log "following new nc-server pid $serverPid"
        }
        $p.Refresh()
        $line = '{0},{1},{2:F1},{3:F1},{4},{5},{6:F1}' -f (Get-Date).ToUniversalTime().ToString('o'), $p.Id, ($p.WorkingSet64 / 1MB), ($p.PrivateMemorySize64 / 1MB), $p.HandleCount, $p.Threads.Count, $p.TotalProcessorTime.TotalSeconds
        Add-Content -Path $csv -Value $line
    }
    if ($now -ge $nextHit) {
        $nextHit = $now.AddSeconds($HitSeconds)
        $lines = foreach ($ep in $endpoints) {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $status = 0
            try {
                $r = Invoke-WebRequest -Uri ($BaseUrl + $ep) -Headers $headers -UseBasicParsing -TimeoutSec 60
                $status = [int]$r.StatusCode
            } catch {
                $resp = $_.Exception.Response
                $status = if ($resp) { [int]$resp.StatusCode } else { -1 }
            }
            '{0},{1},{2},{3}' -f (Get-Date).ToUniversalTime().ToString('o'), $ep, $status, $sw.ElapsedMilliseconds
        }
        Add-Content -Path $httpCsv -Value $lines
    }
    Start-Sleep -Milliseconds 500
}
Write-Log 'soak finished'
Show-Analysis $csv | ForEach-Object { Write-Log $_ }
