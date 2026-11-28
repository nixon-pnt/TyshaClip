"""Local speech recognition and Ollama chat; no cloud credentials required."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from pathlib import Path
import threading
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

try:
    from dotenv import load_dotenv
except ImportError:  # Keep diagnostics and unit tests usable before installation.
    pass
else:
    load_dotenv(Path(__file__).resolve().parent / ".env", override=False)

logger = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parent
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma3:1b")
_MODEL = None
_MODEL_KEY = None
_CUDA_FAILED = False
_MODEL_LOCK = threading.RLock()
_CHAT_LOCK = threading.Lock()


def _cpu_threads() -> int:
    return max(1, int(os.environ.get("CLIP_CPU_THREADS", min(8, os.cpu_count() or 2))))


def _requested_device() -> str:
    device = os.environ.get("CLIP_DEVICE", "cpu").strip().lower()
    if device not in {"auto", "cpu", "cuda"}:
        raise ValueError("CLIP_DEVICE debe ser auto, cpu o cuda.")
    if device == "cpu" or _CUDA_FAILED:
        return "cpu"
    if device == "cuda":
        return "cuda"
    try:
        import ctranslate2
        return "cuda" if ctranslate2.get_cuda_device_count() > 0 else "cpu"
    except Exception:
        return "cpu"


def _load_model(device: str):
    global _MODEL, _MODEL_KEY
    name = os.environ.get("WHISPER_MODEL", "small")
    cache = os.environ.get("WHISPER_CACHE", str(ROOT / ".cache" / "whisper"))
    key = (name, device, cache, _cpu_threads())
    if _MODEL is not None and _MODEL_KEY == key:
        return _MODEL
    try:
        from faster_whisper import WhisperModel
    except ImportError as exc:
        raise RuntimeError("Falta faster-whisper. Ejecuta el instalador del proyecto.") from exc
    # Release a previous GPU model before allocating a replacement on CPU.
    _MODEL = None
    _MODEL_KEY = None
    model = WhisperModel(
        name,
        device=device,
        compute_type="float16" if device == "cuda" else "int8",
        cpu_threads=_cpu_threads(),
        num_workers=1,
        download_root=cache,
    )
    _MODEL, _MODEL_KEY = model, key
    logger.info("Whisper local: %s (%s)", name, device)
    return model


def transcribe_audio(
    audio_path: str,
    language: str = "auto",
    word_timestamps: bool = False,
    task: str = "transcribe",
) -> list:
    """Return Whisper segments, retrying on CPU if CUDA fails at any stage.

    The generator is consumed inside the lock: inference is lazy, and allowing
    callers to consume it outside the lock would run concurrent model sessions.
    Whisper's ``translate`` task translates speech into English.
    """
    global _CUDA_FAILED, _MODEL, _MODEL_KEY
    if not Path(audio_path).is_file():
        raise FileNotFoundError(audio_path)
    if task not in {"transcribe", "translate"}:
        raise ValueError("La tarea Whisper debe ser transcribe o translate.")
    lang = None if language in (None, "", "auto", "Auto-detectar") else language
    with _MODEL_LOCK:
        device = _requested_device()
        try:
            model = _load_model(device)
            segments, _info = model.transcribe(
                str(audio_path), language=lang, task=task,
                word_timestamps=word_timestamps, beam_size=1, vad_filter=True,
            )
            return list(segments)
        except Exception:
            if device != "cuda":
                raise
            logger.warning("Whisper CUDA no está disponible; se reintentará con CPU.")
            _CUDA_FAILED = True
            _MODEL, _MODEL_KEY = None, None
            model = _load_model("cpu")
            segments, _info = model.transcribe(
                str(audio_path), language=lang, task=task,
                word_timestamps=word_timestamps, beam_size=1, vad_filter=True,
            )
            return list(segments)


def _local_ollama_url(host: str) -> str:
    """Accept loopback HTTP endpoints only, including IPv6 loopback.

    Map localhost to a literal address, bypass proxies and refuse redirects so
    transcript text cannot silently be forwarded to a remote service.
    """
    parsed = urlsplit(host)
    if parsed.scheme != "http" or parsed.username or parsed.password:
        raise ValueError("OLLAMA_HOST debe ser una dirección HTTP local sin credenciales.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("OLLAMA_HOST solo debe contener host y puerto, sin rutas.")
    hostname = parsed.hostname
    if hostname == "localhost":
        hostname = "127.0.0.1"
    try:
        address = ipaddress.ip_address(hostname or "")
        port = parsed.port or 11434
    except ValueError as exc:
        raise ValueError("OLLAMA_HOST debe apuntar a localhost, 127.0.0.1 o ::1.") from exc
    if not address.is_loopback or not 1 <= port <= 65535:
        raise ValueError("OLLAMA_HOST debe apuntar a esta computadora (loopback).")
    authority = f"[{address}]" if address.version == 6 else str(address)
    return f"http://{authority}:{port}/api/chat"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "Ollama no debe redirigir la conexión local", headers, fp)


class _OllamaCompletions:
    def __init__(self, host: str, timeout: float):
        self.url = _local_ollama_url(host)
        self.timeout = timeout
        if timeout <= 0:
            raise ValueError("OLLAMA_TIMEOUT debe ser mayor que cero.")
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def create(self, *, model, messages, temperature=0.3, max_tokens=300, response_format=None):
        payload = {
            "model": model, "messages": messages, "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
            "keep_alive": "5m",
        }
        if os.environ.get("CLIP_DEVICE", "cpu").strip().lower() == "cpu":
            payload["options"]["num_gpu"] = 0
        if response_format and response_format.get("type") == "json_object":
            payload["format"] = "json"
        request = Request(
            self.url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            # A small local model need not hold six inference requests at once.
            with _CHAT_LOCK:
                with self.opener.open(request, timeout=self.timeout) as response:
                    result = json.load(response)
        except HTTPError as exc:
            raise RuntimeError(
                f"Ollama devolvió HTTP {exc.code}. Comprueba que el modelo {model} está instalado."
            ) from exc
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            raise RuntimeError("No se pudo consultar Ollama local. Abre Ollama y vuelve a intentar.") from exc
        content = result.get("message", {}).get("content")
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("Ollama local devolvió una respuesta vacía o inválida.")
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def get_chat_client():
    """Small adapter matching the chat response shape consumed by Clip.py."""
    completion = _OllamaCompletions(
        os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"),
        float(os.environ.get("OLLAMA_TIMEOUT", "180")),
    )
    return SimpleNamespace(chat=SimpleNamespace(completions=completion))
