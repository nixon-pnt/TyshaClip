#requires -Version 5.1
<#
Instalador Windows x64. Usa paquetes con manifiestos de Microsoft WinGet;
no ejecuta scripts remotos ni cambia permanentemente ExecutionPolicy.
Opciones: -SkipModels, -SkipOllama, -SkipNode.
#>
[CmdletBinding()]
param([switch]$SkipModels, [switch]$SkipOllama, [switch]$SkipNode)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$script:NeedsRestart = $false
$script:OptionalFailures = [System.Collections.Generic.List[string]]::new()

function Update-SessionPath {
    $paths = @([Environment]::GetEnvironmentVariable('Path', 'Machine'),
        [Environment]::GetEnvironmentVariable('Path', 'User'), $env:PATH,
        (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Ollama'))
    $env:PATH = ($paths | Where-Object { $_ }) -join ';'
}

function Invoke-Checked {
    param([string]$Executable, [string[]]$Arguments, [string]$Description)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Description fallo (codigo $LASTEXITCODE). Corrige el error y vuelve a ejecutar INSTALAR.bat."
    }
}

function Install-WinGetPackage {
    param([string]$Id)
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
        throw 'Falta WinGet. Instala o actualiza App Installer desde Microsoft Store: https://aka.ms/getwinget y vuelve a ejecutar INSTALAR.bat. Tambien puedes usar la instalacion manual del README.'
    }
    Write-Host "Descargando/instalando $Id ..." -ForegroundColor Cyan
    & winget.exe install --id $Id --exact --source winget --architecture x64 --accept-package-agreements --accept-source-agreements --disable-interactivity
    $result = $LASTEXITCODE
    # 0x8A15002B = la version instalada no tiene actualizacion aplicable.
    if ($result -eq 3010 -or $result -eq 1641) {
        $script:NeedsRestart = $true
    } elseif ($result -ne 0 -and $result -ne -1978335189) {
        throw "WinGet no pudo instalar $Id (codigo $result). Revisa el error mostrado y vuelve a ejecutar el instalador."
    }
    Update-SessionPath
}

function Find-Python311 {
    $candidates = [System.Collections.Generic.List[string]]::new()
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        try {
            $found = & py.exe -3.11 -c 'import sys; print(sys.executable)' 2>$null
            if ($LASTEXITCODE -eq 0 -and $found) { $candidates.Add([string]$found) }
        } catch { }
    }
    $candidates.Add((Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'))
    $candidates.Add((Join-Path $env:ProgramFiles 'Python311\python.exe'))
    $onPath = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($onPath -and $onPath.Source -notmatch 'WindowsApps') { $candidates.Add($onPath.Source) }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            try {
                & $candidate -c "import sys,struct; sys.exit(0 if sys.version_info[:2] == (3,11) and struct.calcsize('P') == 8 else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) { return $candidate }
            } catch { }
        }
    }
    return $null
}

function Test-OllamaReady {
    try {
        $null = Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2
        return $true
    } catch { return $false }
}

try {
    if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
        throw 'Este instalador requiere Windows x64 Intel/AMD. Consulta el README para otras plataformas.'
    }
    Write-Host 'Instalacion local de Clip de Videos Automaticos' -ForegroundColor Cyan
    Write-Host 'Se descargaran programas, bibliotecas y modelos de Internet. Puede tardar varios minutos y ocupar varios GB.'
    Write-Host 'Windows puede pedir permiso de administrador para instalar dependencias.'
    Update-SessionPath

    $python = Find-Python311
    if (-not $python) {
        Install-WinGetPackage 'Python.Python.3.11'
        $python = Find-Python311
    }
    if (-not $python) { throw 'No se encontro Python 3.11 de 64 bits. Reinicia Windows si lo solicita y vuelve a ejecutar INSTALAR.bat.' }

    if (-not (Get-Command ffmpeg.exe -ErrorAction SilentlyContinue) -or -not (Get-Command ffprobe.exe -ErrorAction SilentlyContinue)) {
        Install-WinGetPackage 'Gyan.FFmpeg'
    }
    if (-not (Get-Command ffmpeg.exe -ErrorAction SilentlyContinue) -or -not (Get-Command ffprobe.exe -ErrorAction SilentlyContinue)) {
        throw 'FFmpeg/FFprobe no quedaron disponibles en PATH. Abre una nueva consola o reinicia Windows y repite INSTALAR.bat.'
    }
    if (-not $SkipNode) {
        try {
            if (-not (Get-Command node.exe -ErrorAction SilentlyContinue)) { Install-WinGetPackage 'OpenJS.NodeJS.LTS' }
            if (-not (Get-Command node.exe -ErrorAction SilentlyContinue)) { throw 'Node.js no esta disponible en PATH.' }
        } catch { $script:OptionalFailures.Add("YouTube/Node.js: $($_.Exception.Message)") }
    }
    if (-not $SkipOllama) {
        try {
            if (-not (Get-Command ollama.exe -ErrorAction SilentlyContinue)) { Install-WinGetPackage 'Ollama.Ollama' }
            if (-not (Get-Command ollama.exe -ErrorAction SilentlyContinue)) { throw 'Ollama no esta disponible en PATH.' }
        } catch { $script:OptionalFailures.Add("IA de texto/Ollama: $($_.Exception.Message)") }
    }

    $venvDir = Join-Path $ProjectRoot '.venv'
    $venvPython = Join-Path $venvDir 'Scripts\python.exe'
    if (Test-Path -LiteralPath $venvDir) {
        if (-not (Test-Path -LiteralPath $venvPython)) { throw 'Existe una .venv incompleta. Renombra esa carpeta y vuelve a ejecutar el instalador.' }
        Invoke-Checked $venvPython @('-c', "import sys,struct; sys.exit(0 if sys.version_info[:2] == (3,11) and struct.calcsize('P') == 8 else 1)") 'Validacion de .venv: se requiere Python 3.11 x64'
    } else {
        Invoke-Checked $python @('-m', 'venv', $venvDir) 'Creacion del entorno virtual'
    }
    Invoke-Checked $venvPython @('-m', 'pip', 'install', '--upgrade', 'pip', 'wheel') 'Actualizacion de pip'
    Invoke-Checked $venvPython @('-m', 'pip', 'install', '-r', (Join-Path $ProjectRoot 'requirements.txt')) 'Instalacion de bibliotecas'
    Invoke-Checked $venvPython @('-m', 'pip', 'check') 'Compatibilidad de bibliotecas'
    if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot '.env'))) {
        Copy-Item -LiteralPath (Join-Path $ProjectRoot '.env.example') -Destination (Join-Path $ProjectRoot '.env')
    }

    if (-not $SkipModels) {
        Write-Host 'Descargando el modelo Whisper configurado; se conserva en .cache/whisper por defecto.' -ForegroundColor Cyan
        $downloadWhisper = @'
import os
from dotenv import load_dotenv
from faster_whisper import download_model
load_dotenv('.env', override=False)
model = os.getenv('WHISPER_MODEL', 'small')
cache = os.getenv('WHISPER_CACHE', '.cache/whisper')
print(download_model(model, cache_dir=cache))
'@
        Invoke-Checked $venvPython @('-c', $downloadWhisper) 'Descarga de Whisper'
        if (-not $SkipOllama -and (Get-Command ollama.exe -ErrorAction SilentlyContinue)) {
            try {
                # La precarga usa la configuracion local real, sin interpretar .env como codigo.
                $readConfig = @'
import os, json
from dotenv import load_dotenv
load_dotenv('.env', override=False)
print(json.dumps({'host': os.getenv('OLLAMA_HOST', 'http://127.0.0.1:11434'), 'model': os.getenv('OLLAMA_MODEL', 'gemma3:1b')}))
'@
                $configText = & $venvPython -c $readConfig
                if ($LASTEXITCODE -ne 0) { throw 'No se pudo leer la configuracion de Ollama.' }
                $config = $configText | ConvertFrom-Json
                if ($config.host -notin @('http://127.0.0.1:11434', 'http://localhost:11434')) { throw 'Para precargar automaticamente usa OLLAMA_HOST=http://127.0.0.1:11434. Para otra direccion, descarga el modelo manualmente.' }
                $env:OLLAMA_HOST = $config.host
                if (-not (Test-OllamaReady)) {
                    Start-Process -FilePath (Get-Command ollama.exe).Source -ArgumentList 'serve' -WindowStyle Hidden | Out-Null
                    for ($attempt = 0; $attempt -lt 20; $attempt++) {
                        if (Test-OllamaReady) { break }
                        Start-Sleep -Seconds 1
                    }
                }
                if (-not (Test-OllamaReady)) { throw 'Ollama no respondio. Abre Ollama y vuelve a ejecutar INSTALAR.bat.' }
                Invoke-Checked (Get-Command ollama.exe).Source @('pull', [string]$config.model) 'Descarga del modelo de Ollama'
            } catch { $script:OptionalFailures.Add("Modelo de Ollama: $($_.Exception.Message)") }
        }
    }

    Invoke-Checked $venvPython @((Join-Path $PSScriptRoot 'doctor.py')) 'Comprobacion de dependencias'
    if ($script:NeedsRestart) { Write-Warning 'Un instalador ha solicitado reiniciar Windows. Reinicia antes de abrir la aplicacion.' }
    if ($script:OptionalFailures.Count -gt 0) {
        Write-Warning 'El nucleo local esta instalado, pero faltan componentes opcionales:'
        $script:OptionalFailures | ForEach-Object { Write-Warning $_ }
        Write-Host 'Puedes usar archivos locales. Repite INSTALAR.bat para completar los componentes que faltan.'
        exit 2
    }
    if ($SkipModels) { Write-Warning 'Modelos omitidos: Whisper se descargara al primer uso; descarga el modelo de Ollama antes de usar la IA de texto.' }
    Write-Host 'Instalacion terminada. Abre INICIAR.bat; INICIAR_CPU.bat fuerza el procesamiento sin NVIDIA.' -ForegroundColor Green
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($script:NeedsRestart) { Write-Host 'Reinicia Windows y vuelve a ejecutar INSTALAR.bat.' }
    exit 1
}
