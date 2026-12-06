# Run SQL against the local Network Cartographer DB without echoing the password.
# Usage: powershell -File scripts/perf/psql.ps1 -Sql "SELECT 1"   (or -File query.sql)
param([string]$Sql = "", [string]$File = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$cfg = [IO.File]::ReadAllText((Join-Path $root "config\nc.local.toml"))
$pw = [regex]::Match($cfg, '(?m)^\s*superuser_password\s*=\s*"([^"]*)"').Groups[1].Value
$db = [regex]::Match($cfg, '(?m)^\s*database\s*=\s*"([^"]*)"').Groups[1].Value
if (-not $db) { $db = "network_cartographer" }
$psql = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" | Select-Object -First 1 -ExpandProperty FullName
$env:PGPASSWORD = $pw
try {
    if ($File) { & $psql -h 127.0.0.1 -U postgres -d $db -X -P pager=off -f $File }
    else { & $psql -h 127.0.0.1 -U postgres -d $db -X -P pager=off -c $Sql }
} finally { Remove-Item Env:PGPASSWORD }
