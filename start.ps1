# ========================================
# Link Seguro - Start Script
# Caminho: C:\Users\arthu\OneDrive\Desktop\link-seguro-min
# ========================================

param([switch]$Cleanup, [switch]$Help)

$ErrorActionPreference = "Continue"
$projectPath = "C:\Users\arthu\OneDrive\Desktop\link-seguro-min"

function Show-Help {
    Write-Host "LINK SEGURO - USO:" -ForegroundColor Cyan
    Write-Host "  .\start.ps1           - Inicia tudo" -ForegroundColor Gray
    Write-Host "  .\start.ps1 -Cleanup  - Para tudo" -ForegroundColor Gray
    Write-Host "  .\start.ps1 -Help     - Ajuda" -ForegroundColor Gray
    exit 0
}

function Stop-AllServices {
    Write-Host "`n🛑 Parando serviços..." -ForegroundColor Yellow
    Get-Job | Stop-Job -ErrorAction SilentlyContinue
    Get-Job | Remove-Job -ErrorAction SilentlyContinue
    
    $proc8000 = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
    if ($proc8000) { 
        Stop-Process -Id $proc8000[0].OwningProcess -Force -ErrorAction SilentlyContinue 
    }
    
    $proc8088 = Get-NetTCPConnection -LocalPort 8088 -ErrorAction SilentlyContinue
    if ($proc8088) {
        foreach ($conn in $proc8088) {
            if ($conn.OwningProcess -gt 4) {
                Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Start-Sleep -Seconds 2
}

function Test-Prerequisites {
    Write-Host "`n🔍 Verificando pré-requisitos..." -ForegroundColor Cyan
    
    $envPath = Join-Path $projectPath ".env"
    Write-Host "   Procurando .env em: $envPath" -ForegroundColor Gray
    
    if (-not (Test-Path $envPath)) {
        Write-Host "   ❌ .env não encontrado em: $envPath" -ForegroundColor Red
        Write-Host "   Arquivos na pasta:" -ForegroundColor Yellow
        Get-ChildItem $projectPath | Select-Object -First 10 | ForEach-Object {
            Write-Host "      - $($_.Name)" -ForegroundColor Gray
        }
        exit 1
    }
    Write-Host "   ✅ .env encontrado" -ForegroundColor Green
    
    if (-not (Test-Path "$projectPath\.venv\Scripts\python.exe")) {
        Write-Host "   ❌ .venv não encontrado!" -ForegroundColor Red
        exit 1
    }
    Write-Host "   ✅ .venv encontrado" -ForegroundColor Green
    
    if (-not (Test-Path "$projectPath\cloudflare\cloudflared.exe")) {
        Write-Host "   ❌ cloudflared.exe não encontrado!" -ForegroundColor Red
        exit 1
    }
    Write-Host "   ✅ cloudflared.exe encontrado" -ForegroundColor Green
}

if ($Help) { Show-Help }
if ($Cleanup) {
    Stop-AllServices
    Write-Host "`n✅ Limpeza concluída!" -ForegroundColor Green
    exit 0
}

Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║           🚀 LINK SEGURO - INICIANDO DEPLOY              ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

Stop-AllServices
Test-Prerequisites

# Backend
Write-Host "`n🔧 Iniciando Backend..." -ForegroundColor Cyan
$backendJob = Start-Job -ScriptBlock {
    param($path)
    cd $path
    & ".\.venv\Scripts\python.exe" -m uvicorn api.main:app --host 0.0.0.0 --port 8000
} -ArgumentList $projectPath

Start-Sleep -Seconds 5

try {
    $response = Invoke-WebRequest -Uri "http://localhost:8000/healthz" -TimeoutSec 10 -UseBasicParsing
    Write-Host "   ✅ Backend OK (Job: $($backendJob.Id))" -ForegroundColor Green
} catch {
    Write-Host "   ❌ Backend falhou!" -ForegroundColor Red
    Receive-Job -Id $backendJob.Id
    exit 1
}

# Frontend
Write-Host "`n🌐 Iniciando Frontend..." -ForegroundColor Cyan
$frontendJob = Start-Job -ScriptBlock {
    param($path)
    cd "$path\front"
    python -m http.server 8088
} -ArgumentList $projectPath

Start-Sleep -Seconds 3

try {
    Invoke-WebRequest -Uri "http://localhost:8088" -TimeoutSec 10 -UseBasicParsing | Out-Null
    Write-Host "   ✅ Frontend OK (Job: $($frontendJob.Id))" -ForegroundColor Green
} catch {
    Write-Host "   ❌ Frontend falhou!" -ForegroundColor Red
    exit 1
}

# Tunnel
Write-Host "`n☁️  Iniciando Tunnel..." -ForegroundColor Cyan
$tunnelJob = Start-Job -ScriptBlock {
    param($path)
    cd "$path\cloudflare"
    & ".\cloudflared.exe" tunnel --config config.yml run link-seguro-prod
} -ArgumentList $projectPath

Start-Sleep -Seconds 5
Write-Host "   ✅ Tunnel iniciado (Job: $($tunnelJob.Id))" -ForegroundColor Green

Write-Host "`n╔══════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║              ✨ LINK SEGURO ESTÁ ONLINE! ✨              ║" -ForegroundColor Green
Write-Host "║                                                          ║" -ForegroundColor Green
Write-Host "║  🌐 Local:                                               ║" -ForegroundColor Green
Write-Host "║     Backend:  http://localhost:8000                      ║" -ForegroundColor Green
Write-Host "║     Frontend: http://localhost:8088                      ║" -ForegroundColor Green
Write-Host "║                                                          ║" -ForegroundColor Green
Write-Host "║  🌍 Público:                                             ║" -ForegroundColor Green
Write-Host "║     Site: https://www.vitorroman.com.br                  ║" -ForegroundColor Green
Write-Host "║     API:  https://api.vitorroman.com.br                  ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Green

Write-Host "`n⏳ Mantendo rodando... (Ctrl+C para parar)" -ForegroundColor Cyan

try {
    while ($true) { Start-Sleep -Seconds 10 }
} finally {
    Stop-AllServices
}