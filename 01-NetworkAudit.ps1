#Requires -Version 5.1
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][switch]$Authorized,
 [string]$OutputDir=(Join-Path $PSScriptRoot 'Evidence')
)
$ErrorActionPreference='Stop'
if (-not $Authorized) { throw 'Confirm written authorization for 192.168.3.0/24.' }
$exe=(Get-Command nmap.exe -ErrorAction Stop).Source
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$prefix=Join-Path $OutputDir ('nmap-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
# Fixed RFC1918 scope, only 254 usable addresses; no vulnerability scripts, exploit, auth attempt, UDP or aggressive scan.
# -Pn avoids ICMP false negatives; it does NOT prove hosts are online.
& $exe -n -Pn -sT -sV --version-light -T2 --max-rate 50 --max-retries 2 --host-timeout 90s -p 80,88,443,8000,8080,8443,8888,5985,5986 -oA $prefix '192.168.3.1-254'
if ($LASTEXITCODE -ne 0) { throw "Nmap exited $LASTEXITCODE. Do not interpret incomplete output as clean." }
Write-Host "Saved: $prefix.xml and accompanying Nmap logs"
