$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$ServerUrl = "http://127.0.0.1:3000"

Write-Host "0) Checking if port 3000 is already in use..." -ForegroundColor Cyan
$portInUse = $false
try {
  $conn = Get-NetTCPConnection -LocalPort 3000 -ErrorAction Stop | Select-Object -First 1
  if ($conn) { $portInUse = $true }
} catch {}

if (-not $portInUse) {
  Write-Host "1) Starting server (new window)..." -ForegroundColor Cyan
  Start-Process powershell -ArgumentList "-NoExit","-Command","cargo run" | Out-Null
  Start-Sleep -Seconds 3
} else {
  Write-Host "1) Server already running on 3000 (skipping start) ✅" -ForegroundColor Green
}

Write-Host "2) Checking /health..." -ForegroundColor Cyan
$h = Invoke-RestMethod -Uri "$ServerUrl/health"
Write-Host "Health OK:" ($h | ConvertTo-Json -Compress) -ForegroundColor Green

Write-Host "`n3) Starting ngrok tunnel..." -ForegroundColor Cyan

# Try ngrok from PATH first, else try local project folder
$ngrokCmd = "ngrok"
$localNgrok = Join-Path $ProjectRoot "ngrok.exe"

if (Get-Command $ngrokCmd -ErrorAction SilentlyContinue) {
  Start-Process $ngrokCmd -ArgumentList "http 3000" | Out-Null
  Write-Host "ngrok started from PATH." -ForegroundColor Green
} elseif (Test-Path $localNgrok) {
  Start-Process $localNgrok -ArgumentList "http 3000" | Out-Null
  Write-Host "ngrok started from .\ngrok.exe" -ForegroundColor Green
} else {
  Write-Host "ngrok not found." -ForegroundColor Yellow
  Write-Host "Download ngrok, put ngrok.exe in this folder, then run:" -ForegroundColor Yellow
  Write-Host "  .\ngrok.exe http 3000" -ForegroundColor Yellow
}

Write-Host "`nDONE." -ForegroundColor Green
Write-Host "Local UI:  $ServerUrl/" -ForegroundColor Green
Write-Host "Share ngrok https URL shown in the ngrok window. - URL ready" -ForegroundColor Green
Write-Host "click 'Run Demo Tests' button." -ForegroundColor Green
