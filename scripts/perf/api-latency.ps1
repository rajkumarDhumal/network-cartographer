# API latency probe (plan §15): p50/p95 per endpoint against the live server on 127.0.0.1.
# Reads the bearer token from config/dev-token and never prints it.
# Usage: powershell -File scripts/perf/api-latency.ps1 [-N 30] [-Port 7878] [-Csv out.csv]
param(
    [int]$N = 30,
    [int]$Port = 7878,
    [string]$Csv = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$token = ([IO.File]::ReadAllText((Join-Path $root "config\dev-token"))).Trim()
$base = "http://127.0.0.1:$Port/api/v1"
Add-Type -AssemblyName System.Net.Http
$client = New-Object System.Net.Http.HttpClient
$client.Timeout = [TimeSpan]::FromSeconds(60)
$client.DefaultRequestHeaders.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $token)

function Get-Body([string]$path) {
    $r = $client.GetAsync("$base$path").GetAwaiter().GetResult()
    return @{ Code = [int]$r.StatusCode; Body = $r.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
}

# A real time-series key for /timeseries (first one the server lists).
$key = $null
try {
    $s = Get-Body "/timeseries/series"
    if ($s.Code -eq 200) {
        $j = $s.Body | ConvertFrom-Json
        $first = if ($j.items) { @($j.items)[0] } else { @($j)[0] }
        if ($first -is [string]) { $key = $first } elseif ($first) { $key = $first.key }
    }
} catch {}
if (-not $key) { $key = "gateway_rtt_ms" }

$endpoints = @(
    "/system/status", "/networks", "/devices", "/graph", "/traffic", "/presence", "/changes",
    "/timeseries?key=$([uri]::EscapeDataString($key))&hours=24", "/predictions", "/lan?hours=24",
    "/enterprise/status", "/surveys", "/lab/presets", "/findings", "/inference", "/infrastructure", "/wifi"
)

function Get-Pct([double[]]$xs, [double]$p) {
    $s = $xs | Sort-Object
    $i = [math]::Ceiling($p * $s.Count) - 1
    if ($i -lt 0) { $i = 0 }
    return $s[$i]
}

$rows = @()
foreach ($ep in $endpoints) {
    $times = New-Object System.Collections.Generic.List[double]
    $code = 0; $bytes = 0
    # one warm-up request
    try { $null = Get-Body $ep } catch {}
    for ($i = 0; $i -lt $N; $i++) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $r = $client.GetAsync("$base$ep").GetAwaiter().GetResult()
            $b = $r.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $sw.Stop()
            $code = [int]$r.StatusCode; $bytes = $b.Length
        } catch { $sw.Stop(); $code = -1 }
        $times.Add($sw.Elapsed.TotalMilliseconds)
    }
    $arr = $times.ToArray()
    $rows += [pscustomobject]@{
        Endpoint = ($ep -replace "key=[^&]+", "key=<k>")
        Status   = $code
        Bytes    = $bytes
        P50ms    = [math]::Round((Get-Pct $arr 0.50), 1)
        P95ms    = [math]::Round((Get-Pct $arr 0.95), 1)
        MaxMs    = [math]::Round(($arr | Measure-Object -Maximum).Maximum, 1)
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
if ($Csv) { $rows | Export-Csv -NoTypeInformation -Path $Csv }
