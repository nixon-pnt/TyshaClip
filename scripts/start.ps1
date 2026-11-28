#requires -Version 5.1
[CmdletBinding()]
param([switch]$Cpu)
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:PATH = @([Environment]::GetEnvironmentVariable('Path', 'Machine'),
    [Environment]::GetEnvironmentVariable('Path', 'User'), $env:PATH,
    (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Ollama')) -join ';'

try {
    $python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python)) { throw 'Primero ejecuta INSTALAR.bat para preparar las dependencias.' }
    if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot '.env'))) {
        Copy-Item -LiteralPath (Join-Path $ProjectRoot '.env.example') -Destination (Join-Path $ProjectRoot '.env')
    }
    if ($Cpu) {
        $env:CLIP_DEVICE = 'cpu'
        $env:CLIP_VIDEO_ENCODER = 'cpu'
        Write-Host 'Modo CPU: transcripcion y exportacion sin NVIDIA.' -ForegroundColor Cyan
    }
    $readHost = @'
import os
from dotenv import load_dotenv
load_dotenv('.env', override=False)
print(os.getenv('OLLAMA_HOST', 'http://127.0.0.1:11434'))
'@
    $ollamaHost = & $python -c $readHost
    if ($LASTEXITCODE -ne 0) { throw 'El entorno Python esta incompleto. Ejecuta INSTALAR.bat.' }
    if ($ollamaHost -in @('http://127.0.0.1:11434', 'http://localhost:11434')) {
        $ollamaReady = $false
        try { $null = Invoke-RestMethod "$ollamaHost/api/tags" -TimeoutSec 2; $ollamaReady = $true } catch { }
        $ollama = Get-Command ollama.exe -ErrorAction SilentlyContinue
        if (-not $ollamaReady -and $ollama) {
            # Solo inicia el servicio si no hay uno escuchando; no termina servicios ajenos.
            $env:OLLAMA_HOST = $ollamaHost
            Start-Process -FilePath $ollama.Source -ArgumentList 'serve' -WindowStyle Hidden | Out-Null
            for ($attempt = 0; $attempt -lt 15; $attempt++) {
                try { $null = Invoke-RestMethod "$ollamaHost/api/tags" -TimeoutSec 1; $ollamaReady = $true; break } catch { }
                Start-Sleep -Seconds 1
            }
        }
        if (-not $ollamaReady) { Write-Warning 'Ollama no responde: las funciones de IA de texto requieren abrir Ollama. La edicion y transcripcion locales siguen disponibles.' }
    }
    Write-Host 'Abriendo Clip en http://127.0.0.1:8501. Cierra esta ventana o pulsa Ctrl+C para detenerlo.' -ForegroundColor Green
    & $python -m streamlit run (Join-Path $ProjectRoot 'Clip.py') --server.address 127.0.0.1 --server.port 8501 --server.headless false --browser.gatherUsageStats false
    exit $LASTEXITCODE
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
