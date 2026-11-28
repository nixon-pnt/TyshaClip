"""Comprueba dependencias sin descargar modelos, iniciar servicios ni modificar archivos."""
from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
failures: list[str] = []


def ok(message: str) -> None:
    print(f"[OK] {message}")


def fail(message: str) -> None:
    failures.append(message)
    print(f"[FALTA] {message}")


def warn(message: str) -> None:
    print(f"[AVISO] {message}")


def run(command: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, check=False)


def main() -> int:
    print("Diagnostico local; no se descargan modelos.")
    print(f"Sistema: {platform.system()} {platform.machine()} / Python {platform.python_version()}")
    if sys.version_info[:2] == (3, 11) and struct.calcsize("P") == 8:
        ok("Python 3.11 de 64 bits")
    else:
        fail("Usa Python 3.11 de 64 bits para las versiones fijadas en requirements.txt.")

    for name in ("streamlit", "yt_dlp", "faster_whisper", "ctranslate2", "numpy", "cv2",
                 "mediapipe", "librosa", "pandas", "PIL", "requests", "scipy", "dotenv"):
        try:
            module = importlib.import_module(name)
            if name == "mediapipe" and not hasattr(module, "solutions"):
                raise RuntimeError("falta mp.solutions; instala mediapipe==0.10.21")
            ok(f"{name} {getattr(module, '__version__', '')}".rstrip())
        except Exception as exc:
            fail(f"{name}: {type(exc).__name__}: {exc}")

    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env", override=False)
    except ImportError:
        pass
    executables: dict[str, str] = {}
    for tool in ("ffmpeg", "ffprobe"):
        local = ROOT / (tool + (".exe" if os.name == "nt" else ""))
        path = str(local) if local.is_file() else shutil.which(tool)
        if not path:
            fail(f"{tool} no encontrado en PATH; instala FFmpeg.")
            continue
        try:
            result = run([path, "-version"])
            if result.returncode:
                raise RuntimeError(f"codigo {result.returncode}")
            executables[tool] = path
            ok(result.stdout.splitlines()[0])
        except Exception as exc:
            fail(f"{tool}: {exc}")

    if "ffmpeg" in executables:
        try:
            ffmpeg = executables["ffmpeg"]
            filters = run([ffmpeg, "-hide_banner", "-filters"])
            if filters.returncode or "subtitles" not in filters.stdout:
                fail("FFmpeg necesita el filtro subtitles (libass) para los subtitulos.")
            else:
                ok("FFmpeg incluye subtitulos libass")
            # Codifica un fotograma sintetico en memoria para verificar CPU/libx264.
            result = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi",
                          "-i", "color=c=black:s=64x64:r=1", "-frames:v", "1",
                          "-c:v", "libx264", "-pix_fmt", "yuv420p", "-f", "null", "-"])
            if result.returncode:
                fail(f"Codificacion CPU/libx264: {result.stderr.strip()}")
            else:
                ok("Codificacion CPU/libx264: funciona sin NVIDIA")
        except Exception as exc:
            fail(f"Prueba FFmpeg: {exc}")

    try:
        import ctranslate2
        types = ctranslate2.get_supported_compute_types("cpu")
        if "int8" not in types:
            fail(f"CTranslate2 no ofrece int8 en esta CPU: {sorted(types)}")
        else:
            ok("Whisper puede usar CPU/int8 (no se cargo ningun modelo)")
    except Exception as exc:
        fail(f"CTranslate2/CPU: {exc}")
    try:
        import ctranslate2
        ok(f"Dispositivos CUDA detectados: {ctranslate2.get_cuda_device_count()} (no requeridos)")
    except Exception as exc:
        warn(f"CUDA no disponible: {exc}. CPU no necesita CUDA.")

    node = shutil.which("node")
    if node:
        try:
            result = run([node, "--version"])
            if result.returncode:
                raise RuntimeError(f"codigo {result.returncode}")
            ok(f"Node.js {result.stdout.strip()} para yt-dlp")
        except Exception as exc:
            warn(f"Node.js no funciona: {exc}")
    else:
        warn("Falta Node.js: algunos enlaces de YouTube pueden fallar. Los archivos locales funcionan.")

    host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "gemma3:1b")
    try:
        sys.path.insert(0, str(ROOT))
        from local_ai import _local_ollama_url, _NoRedirect
        endpoint = _local_ollama_url(host).removesuffix('/api/chat') + '/api/tags'
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(endpoint, timeout=3) as response:
            data = json.load(response)
        names = {entry.get("name", "") for entry in data.get("models", [])}
        if model in names or (":" not in model and f"{model}:latest" in names):
            ok(f"Ollama disponible; modelo {model} instalado")
        else:
            warn(f"Ollama responde pero falta {model}. Ejecuta: ollama pull {model}")
    except (ValueError, OSError, urllib.error.URLError) as exc:
        warn(f"Ollama no disponible: {exc}. Solo se afectan las funciones de IA de texto.")

    print(f"\nResultado: {len(failures)} requisito(s) obligatorio(s) pendiente(s).")
    if not failures:
        print("Dependencias basicas disponibles. No se ha probado una transcripcion completa ni la generacion de texto.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
