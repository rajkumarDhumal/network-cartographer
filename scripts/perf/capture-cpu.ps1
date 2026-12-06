# Sample nc-server CPU% (of one logical core and of the whole machine) and memory while passive capture runs.
# Usage: powershell -File scripts/perf/capture-cpu.ps1 [-Seconds 180] [-Interval 5] [-Port 7878] [-Csv out.csv]
param([int]$Seconds = 180, [int]$Interval = 5, [int]$Port = 7878, [string]$Csv = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$token = ([IO.File]::ReadAllText((Join-Path $root "config\dev-token"))).Trim()
$h = @{ Authorization = "Bearer $token" }
function Get-Capture { (Invoke-WebRequest -UseBasicParsing -Headers $h "http://127.0.0.1:$Port/api/v1/capture/status").Content | ConvertFrom-Json }

$cores = [Environment]::ProcessorCount
$c0 = Get-Capture
$p = Get-Process nc-server
$prevCpu = $p.TotalProcessorTime.TotalSeconds
$prevT = Get-Date
$samples = @()
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds $Interval
    $p = Get-Process -Id $p.Id
    $now = Get-Date
    $cpu = $p.TotalProcessorTime.TotalSeconds
    $dt = ($now - $prevT).TotalSeconds
    $pctCore = 100.0 * ($cpu - $prevCpu) / $dt
    $samples += [pscustomobject]@{
        At = $now.ToString("HH:mm:ss"); PctOneCore = [math]::Round($pctCore, 2); PctMachine = [math]::Round($pctCore / $cores, 2)
        WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1); PrivateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
    }
    $prevCpu = $cpu; $prevT = $now
}
$c1 = Get-Capture
$pkts = $c1.packets - $c0.packets
$secs = ($Seconds)
$vals = $samples | ForEach-Object PctOneCore | Sort-Object
$p95 = $vals[[math]::Max(0, [math]::Ceiling(0.95 * $vals.Count) - 1)]
"capture running: $($c1.running) on $($c1.interface); packets in window: $pkts (~$([math]::Round($pkts / $secs, 1)) pkt/s); bytes: $($c1.bytes - $c0.bytes); dropped: $($c1.dropped - $c0.dropped)"
"logical cores: $cores"
"CPU % of one core: mean $([math]::Round(($vals | Measure-Object -Average).Average, 2)), p95 $p95, max $(($vals | Measure-Object -Maximum).Maximum)"
"CPU % of machine:  mean $([math]::Round((($vals | Measure-Object -Average).Average) / $cores, 2))"
"Working set MB: last $($samples[-1].WorkingSetMB), max $(($samples | Measure-Object WorkingSetMB -Maximum).Maximum); private MB last $($samples[-1].PrivateMB)"
if ($Csv) { $samples | Export-Csv -NoTypeInformation -Path $Csv }
