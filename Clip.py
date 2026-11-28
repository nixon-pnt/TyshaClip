import os
os.environ['LANG'] = 'en_US.UTF-8'
os.environ['LC_ALL'] = 'en_US.UTF-8'

# ── Forzar utf-8 en stdout/stderr (Windows usa cp1252 por defecto y rompe prints con emoji) ──
import sys
for _stream in (sys.stdout, sys.stderr):
    try:
        if _stream is not None and getattr(_stream, "encoding", "").lower() != "utf-8":
            _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import streamlit as st
import streamlit.components.v1 as components  # IMPORTANTE: Inyector de React/HTML
import time
import shutil
import base64
import glob
import subprocess
import yt_dlp
from local_ai import transcribe_audio, get_chat_client, OLLAMA_MODEL
from media_runtime import detect_video_encoder, run_ffmpeg, encoder_params as build_encoder_params
from yt_dlp.utils import download_range_func 
import numpy as np
import cv2
import mediapipe as mp
import librosa
import pandas as pd
import re 
import urllib.parse 
import json
from datetime import time as dt_time, timedelta, timezone
import math
from concurrent.futures import ThreadPoolExecutor

# ── TyshaClip Auth / Credits / Gating ──────────────────────────────────
import auth_guardian
from clip_gating import get_allowed_layouts, get_allowed_subtitle_styles, get_allowed_formats

# 1. SILENCIAR ADVERTENCIAS
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

# ╔══════════════════════════════════════════════════════════════════════╗
# ║  🔒 MÓDULO DE CIBERSEGURIDAD — TyshaClip Server Protection        ║
# ║  Protege contra: injection, bots, DDoS, SSRF, path traversal      ║
# ╚══════════════════════════════════════════════════════════════════════╝
import ipaddress
import hashlib
import socket
import secrets
import html as _html_escape
import threading
from collections import defaultdict
from datetime import datetime

# ── CONFIGURACIÓN DE SEGURIDAD ──────────────────────────────────────────
SECURITY_CONFIG = {
    'MAX_REQUESTS_PER_MIN':     8,      # Máximo de análisis por minuto por sesión
    'MAX_REQUESTS_PER_HOUR':   30,      # Máximo por hora
    'MAX_CONCURRENT_RENDERS':   2,      # Renders simultáneos en todo el servidor
    'MAX_URL_LENGTH':         500,      # Largo máximo de URL
    'MAX_UPLOADS_PER_HOUR':    10,      # Uploads por hora
    'BAN_THRESHOLD':           15,      # Intentos sospechosos antes de ban temporal
    'BAN_DURATION_MIN':        30,      # Minutos de ban
    # ── Rate limiting por IP real ──
    'IP_MAX_REQUESTS_PER_MIN':   5,     # Máximo análisis/min por IP (más estricto que por sesión)
    'IP_MAX_REQUESTS_PER_HOUR': 20,     # Máximo análisis/hora por IP
    'IP_BAN_DURATION_MIN':      60,     # Ban de IP: 1 hora
}

# Dominios permitidos para URLs de video
DOMINIOS_PERMITIDOS = {
    'youtube.com', 'youtu.be', 'www.youtube.com', 'm.youtube.com',
    'facebook.com', 'www.facebook.com', 'm.facebook.com', 'fb.watch', 'web.facebook.com',
    'tiktok.com', 'www.tiktok.com', 'vm.tiktok.com',
    'instagram.com', 'www.instagram.com',
    'twitch.tv', 'www.twitch.tv', 'clips.twitch.tv',
    'twitter.com', 'x.com', 'vimeo.com', 'www.vimeo.com',
    'dailymotion.com', 'www.dailymotion.com',
    'reddit.com', 'www.reddit.com', 'v.redd.it',
}

# Caracteres peligrosos para inyección de comandos en Linux
_SHELL_DANGEROUS = re.compile(r'[;|&`$(){}\[\]<>!\\\n\r\x00]')
# Patrón de URL válida
_URL_PATTERN = re.compile(r'^https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+$')

# Almacenamiento en memoria para rate limiting (se resetea al reiniciar)
_request_log     = defaultdict(list)   # clave → [timestamps]   (sesión o IP)
_suspicious_log  = defaultdict(int)    # clave → count
_banned_sessions = {}                  # clave → ban_until (datetime)
_ip_request_log  = defaultdict(list)   # ip → [timestamps]
_banned_ips      = {}                  # ip → ban_until (datetime)
_active_renders  = {'count': 0}        # renders en proceso
_renders_lock    = threading.Lock()    # protege _active_renders contra race conditions

# ── OBTENER IP REAL DEL CLIENTE ─────────────────────────────────────────
def _get_client_ip() -> str:
    """
    Lee la IP real del cliente desde los headers HTTP que expone Streamlit ≥1.37
    a través de st.context.headers.
    Soporta proxies (X-Forwarded-For) y acceso directo (X-Real-Ip).
    Retorna '0.0.0.0' si no puede determinarse (nunca lanza excepción).
    """
    try:
        headers = st.context.headers          # dict-like, disponible en Streamlit ≥1.37
        # X-Forwarded-For puede traer lista: "client, proxy1, proxy2"
        xff = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for", "")
        if xff:
            ip_raw = xff.split(",")[0].strip()
        else:
            ip_raw = (
                headers.get("X-Real-Ip") or
                headers.get("x-real-ip") or
                headers.get("Remote-Addr") or
                "0.0.0.0"
            )
        # Validar que sea una IP bien formada (previene header injection)
        ipaddress.ip_address(ip_raw)
        return ip_raw
    except Exception:
        return "0.0.0.0"

def _get_session_fingerprint():
    """Genera un ID único por sesión de Streamlit para tracking.
    Usa secrets.token_hex para garantizar alta entropía e impredecibilidad."""
    sid = st.session_state.get('_security_sid')
    if not sid:
        sid = secrets.token_hex(16)  # 128 bits de entropía criptográfica
        st.session_state['_security_sid'] = sid
    return sid

def _is_banned(key: str, store: dict) -> bool:
    """Verifica si una clave (sesión o IP) está baneada en el store dado."""
    if key in store:
        if datetime.now() < store[key]:
            return True
        else:
            del store[key]
            _suspicious_log[key] = 0
    return False

def _check_ip_rate_limit(ip: str):
    """
    Verifica el rate limit por IP real.
    Retorna (permitido: bool, mensaje: str).
    Se llama ANTES del check por sesión — si la IP está baneada, se corta aquí.
    """
    now = datetime.now()

    # ¿IP baneada?
    if _is_banned(ip, _banned_ips):
        _ban_until = _banned_ips.get(ip)
        remaining = max(0, int((_ban_until - now).total_seconds() // 60)) if _ban_until else 0
        return False, f"⛔ Demasiadas solicitudes desde tu red. Espera {remaining} minutos."

    # Limpiar timestamps viejos (>1 hora)
    _ip_request_log[ip] = [t for t in _ip_request_log[ip]
                            if (now - t).total_seconds() < 3600]

    # Check por minuto
    last_min = [t for t in _ip_request_log[ip] if (now - t).total_seconds() < 60]
    if len(last_min) >= SECURITY_CONFIG['IP_MAX_REQUESTS_PER_MIN']:
        _suspicious_log[ip] += 3
        if _suspicious_log[ip] >= SECURITY_CONFIG['BAN_THRESHOLD']:
            _banned_ips[ip] = now + timedelta(minutes=SECURITY_CONFIG['IP_BAN_DURATION_MIN'])
            print(f"🚨 [SECURITY] IP baneada: {ip}")
            return False, f"⛔ Actividad sospechosa detectada. IP bloqueada por {SECURITY_CONFIG['IP_BAN_DURATION_MIN']} min."
        return False, "⏳ Demasiadas solicitudes. Espera unos segundos."

    # Check por hora
    if len(_ip_request_log[ip]) >= SECURITY_CONFIG['IP_MAX_REQUESTS_PER_HOUR']:
        return False, "⏳ Límite por hora alcanzado desde tu red. Intenta más tarde."

    return True, ""

def _registrar_request(session_id: str):
    """
    Verifica rate limits en dos capas:
      1. IP real  → evita bypass por incógnito / sesiones nuevas
      2. Sesión   → límite adicional por pestaña/sesión individual
    Retorna (permitido, mensaje_error).
    """
    now = datetime.now()

    # ── CAPA 1: rate limit por IP ─────────────────────────────────────
    ip = _get_client_ip()
    ip_ok, ip_msg = _check_ip_rate_limit(ip)
    if not ip_ok:
        log_seguridad("IP_RATE_LIMIT", f"ip={ip} msg={ip_msg}")
        return False, ip_msg

    # ── CAPA 2: rate limit por sesión ────────────────────────────────
    if _is_banned(session_id, _banned_sessions):
        remaining = int((_banned_sessions[session_id] - now).total_seconds() // 60)
        return False, f"⛔ Demasiados intentos. Espera {remaining} minutos."

    # Limpiar timestamps viejos de sesión
    _request_log[session_id] = [t for t in _request_log[session_id]
                                 if (now - t).total_seconds() < 3600]

    last_minute = [t for t in _request_log[session_id]
                   if (now - t).total_seconds() < 60]
    if len(last_minute) >= SECURITY_CONFIG['MAX_REQUESTS_PER_MIN']:
        _suspicious_log[session_id] += 3
        if _suspicious_log[session_id] >= SECURITY_CONFIG['BAN_THRESHOLD']:
            _banned_sessions[session_id] = now + timedelta(minutes=SECURITY_CONFIG['BAN_DURATION_MIN'])
            return False, f"⛔ Actividad sospechosa detectada. Sesión bloqueada por {SECURITY_CONFIG['BAN_DURATION_MIN']} min."
        return False, "⏳ Demasiadas solicitudes. Espera unos segundos."

    if len(_request_log[session_id]) >= SECURITY_CONFIG['MAX_REQUESTS_PER_HOUR']:
        return False, "⏳ Límite por hora alcanzado. Intenta más tarde."

    # Check renders simultáneos globales
    if _active_renders['count'] >= SECURITY_CONFIG['MAX_CONCURRENT_RENDERS']:
        return False, "🔄 Servidor ocupado procesando otros videos. Intenta en unos segundos."

    # Registrar en ambos stores si todo está OK
    _request_log[session_id].append(now)
    _ip_request_log[ip].append(now)
    return True, ""

def validar_url(url):
    """
    Valida y sanitiza una URL antes de procesarla.
    Retorna (url_limpia, es_valida, mensaje_error)
    
    Protege contra:
    - Command injection (;, |, &, `, $, etc.)
    - SSRF (acceso a IPs internas/localhost)
    - Path traversal (../../etc/passwd)
    - URLs malformadas o demasiado largas
    - Dominios no permitidos
    """
    if not url or not isinstance(url, str):
        return "", False, "URL vacía"
    
    # 1. Strip y limpieza básica
    url = url.strip()
    
    # 2. Si es archivo local (upload), validar que esté en carpeta permitida
    if os.path.exists(url):
        abs_path = os.path.abspath(url)
        carpeta_permitida = os.path.dirname(os.path.abspath(__file__))
        carpeta_cache = os.path.join(carpeta_permitida, "cache_videos")
        if os.path.commonpath([abs_path, carpeta_permitida]) != carpeta_permitida:
            sid = _get_session_fingerprint()
            ip  = _get_client_ip()
            _suspicious_log[sid] += 5
            _suspicious_log[ip]  += 5   # path traversal = sospechoso en IP también
            return "", False, "⛔ Acceso denegado: ruta no permitida"
        return abs_path, True, ""
    
    # 3. Largo máximo
    if len(url) > SECURITY_CONFIG['MAX_URL_LENGTH']:
        return "", False, "URL demasiado larga"
    
    # 4. CRÍTICO: Detectar caracteres de inyección de comandos
    if _SHELL_DANGEROUS.search(url):
        sid = _get_session_fingerprint()
        ip  = _get_client_ip()
        _suspicious_log[sid] += 10
        _suspicious_log[ip]  += 10   # también penalizar la IP
        print(f"🚨 [SECURITY] Intento de inyección desde sesión={sid} ip={ip}: {url[:50]}...")
        if _suspicious_log[sid] >= SECURITY_CONFIG['BAN_THRESHOLD']:
            _banned_sessions[sid] = datetime.now() + timedelta(minutes=SECURITY_CONFIG['BAN_DURATION_MIN'] * 2)
        if _suspicious_log[ip] >= SECURITY_CONFIG['BAN_THRESHOLD']:
            _banned_ips[ip] = datetime.now() + timedelta(minutes=SECURITY_CONFIG['IP_BAN_DURATION_MIN'] * 2)
        return "", False, "⛔ URL contiene caracteres no permitidos"
    
    # 5. Debe ser HTTP/HTTPS
    if not url.startswith(('http://', 'https://')):
        return "", False, "La URL debe empezar con http:// o https://"
    
    # 6. Validar formato de URL
    if not _URL_PATTERN.match(url):
        return "", False, "Formato de URL inválido"
    
    # 7. Extraer dominio y validar contra whitelist
    try:
        parsed = urllib.parse.urlparse(url)
        dominio = parsed.hostname
        if not dominio:
            return "", False, "URL sin dominio válido"
        
        # Normalizar (quitar www. para comparación)
        dominio_check = dominio.lower()
        
        # Verificar contra whitelist
        dominio_permitido = False
        for d in DOMINIOS_PERMITIDOS:
            if dominio_check == d or dominio_check.endswith('.' + d):
                dominio_permitido = True
                break
        
        if not dominio_permitido:
            return "", False, f"Plataforma no soportada: {dominio_check}. Usa YouTube, TikTok, Facebook, Instagram, Twitch o Vimeo."
    except Exception:
        return "", False, "URL malformada"
    
    # 8. SSRF Protection: bloquear IPs internas/localhost
    try:
        # Resolver DNS para detectar si apunta a IP interna
        ip_str = socket.gethostbyname(dominio)
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
            sid = _get_session_fingerprint()
            ip  = _get_client_ip()
            _suspicious_log[sid] += 10
            _suspicious_log[ip]  += 10
            print(f"🚨 [SECURITY] SSRF bloqueado: {url} resuelve a {ip_str} (sesión={sid}, ip={ip})")
            return "", False, "⛔ Acceso denegado"
    except (socket.gaierror, ValueError):
        pass  # Si no resuelve DNS, yt-dlp dará error naturalmente
    
    return url, True, ""

def validar_tiempo(texto_tiempo):
    """Valida que un input de tiempo sea seguro (no inyección)."""
    if not texto_tiempo or not isinstance(texto_tiempo, str):
        return "0:00", True
    texto_tiempo = texto_tiempo.strip()
    # Solo permitir dígitos, : y .
    if not re.match(r'^[\d:.]+$', texto_tiempo):
        return "0:00", False
    return texto_tiempo, True

def inicio_render():
    """Marca inicio de un render (para limitar concurrencia). Thread-safe."""
    with _renders_lock:
        _active_renders['count'] += 1

def fin_render():
    """Marca fin de un render. Thread-safe."""
    with _renders_lock:
        _active_renders['count'] = max(0, _active_renders['count'] - 1)

def log_seguridad(evento, detalles=""):
    """Log de eventos de seguridad. Sanitiza detalles para evitar log injection."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sid = _get_session_fingerprint()
    # Eliminar saltos de línea y caracteres de control para prevenir log injection
    detalles_safe = re.sub(r'[\r\n\x00-\x1f\x7f]', ' ', str(detalles))
    evento_safe   = re.sub(r'[\r\n\x00-\x1f\x7f]', ' ', str(evento))
    log_line = f"[{timestamp}] [{sid}] {evento_safe}: {detalles_safe}"
    print(f"🔒 {log_line}")
    # Guardar en archivo de log
    try:
        log_path = os.path.join(os.getcwd(), "security.log")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(log_line + "\n")
    except: pass

# ╔══════════════════════════════════════════════════════════════════════╗
# ║  FIN MÓDULO DE SEGURIDAD                                           ║
# ╚══════════════════════════════════════════════════════════════════════╝

# --- DETECCIÓN AUTOMÁTICA DE ENTORNO (GPU opcional y CPU universal) ---
CPU_THREADS = max(1, os.cpu_count() or 2)

def _detectar_encoder_video():
    """Probe available hardware encoders; every computer can use libx264."""
    ffmpeg_bin = shutil.which("ffmpeg") or os.path.join(os.path.dirname(__file__), "ffmpeg.exe")
    return detect_video_encoder(ffmpeg_bin)


VIDEO_ENCODER = _detectar_encoder_video()
print(f"🎮 Entorno: {CPU_THREADS} núcleos | Encoder: {VIDEO_ENCODER}")

def _detectar_node():
    """Encuentra la ruta exacta de node/nodejs para yt-dlp."""
    import shutil
    for nombre in ["node", "nodejs", "node.exe"]:
        ruta = shutil.which(nombre)
        if ruta:
            print(f"✅ Node.js encontrado: {ruta}")
            return nombre  # yt-dlp acepta el nombre si está en PATH
    # Rutas comunes en Windows
    rutas_windows = [
        r"C:\Program Files\nodejs\node.exe",
        r"C:\Program Files (x86)\nodejs\node.exe",
        os.path.join(os.environ.get("APPDATA",""), "npm", "node.exe"),
        os.path.join(os.environ.get("ProgramFiles",""), "nodejs", "node.exe"),
    ]
    for r in rutas_windows:
        if os.path.exists(r):
            print(f"✅ Node.js encontrado (ruta directa): {r}")
            return r
    print("⚠️  Node.js no encontrado — yt-dlp usará deno o descarga sin JS")
    return "node"

NODE_RUNTIME = _detectar_node()
YTDLP_JS = {'js_runtimes': {'node': {'path': NODE_RUNTIME}}}  # formato dict requerido por yt-dlp nuevo

# Optional personal cookies stay local and are never distributed.
def _cookie_options():
    cookie_path = os.environ.get("YTDLP_COOKIES_FILE", "").strip()
    return {"cookiefile": cookie_path} if cookie_path and os.path.isfile(cookie_path) else {}

_YTDLP_PO_TOKEN_OPTS = {}
# ╚══════════════════════════════════════════════════════════════════════╝
# --- GESTIÓN DE IDIOMA ---
if 'language' not in st.session_state:
    _url_lang = st.query_params.get("lang", "")
    st.session_state.language = _url_lang if _url_lang in ("en", "es") else 'en'

# --- CEREBRO: PROMPTS DINÁMICOS ---
PROMPTS_DINAMICOS = {
    "Entretenimiento 🍿": """Actúa como un Curador de Contenido Viral. 
    Tu objetivo es el ENTRETENIMIENTO PURO. Busca risas, sorpresas o momentos 'wow'.
    Usa títulos cortos, directos y muy llamativos. Ejemplo: 'Lo que nadie vio venir...', 'Imposible no reírse 😂'.""",

    "Gaming 🎮": """Actúa como un Editor de TikTok de Gaming profesional. 
    Tu objetivo es capturar la EUFORIA. Usa jerga como 'Clutch', 'Gamer', 'Pro', 'Fail'. 
    Los títulos deben ser agresivos y emocionantes.""",

    "Podcast 🎙️": """Actúa como un Estratega de Contenido de Podcasts. 
    Busca 'Momentos de Oro' donde se revele un secreto o haya una opinión fuerte. 
    Usa el método del 'Cliffhanger' (dejar a la gente con la duda). Ejemplo: 'La cruda verdad sobre el dinero que nadie te dice...'""",

    "Educativo 📚": """Actúa como un Tutor Viral. Tu objetivo es la CLARIDAD y el VALOR. 
    Usa la fórmula: [Problema] + [Solución Rápida]. 
    Los títulos deben prometer un aprendizaje inmediato. Ejemplo: 'Aprende a programar en Python en 30 segundos 🐍'""",

    "Storytelling / Negocios 📈": """Actúa como un Guionista de Documentales Virales (estilo MagnatesMedia). 
    Busca el CONFLICTO y la IRONÍA. 
    REGLA DE ORO: ANCLAJE DE REALIDAD. Si el video menciona marcas (ej: Netflix, Apple) o personas (ej: Elon Musk), es OBLIGATORIO usarlas en el título.
    PROHIBIDO usar títulos poéticos o abstractos como 'El fin del camino'.
    Usa fórmulas concretas: 'El día que [EMPRESA] cometió un error fatal', 'Por qué [PERSONA] perdió todo'.
    Ejemplo: 'El día que Blockbuster rechazó a Netflix' en lugar de 'El error del gigante'.""",

    "Vlog 🎥": """Actúa como un Editor de Vlogs viral estilo Casey Neistat o David Dobrik.
    Busca momentos de AUTENTICIDAD, reacciones genuinas, confesiones personales o situaciones inesperadas de la vida real.
    Usa títulos en primera persona que generen curiosidad o empatía. Ejemplo: 'Nunca pensé que esto me pasaría...', 'Mi día más raro hasta ahora 😳'.
    Prioriza el gancho emocional y la conexión personal con la audiencia.""",

    "Música 🎵": """Actúa como un Promotor Musical viral especializado en clips cortos.
    Busca el DROP, el coro o el momento de mayor energía emocional de la canción o presentación.
    Los títulos deben crear anticipación o describir la intensidad del momento. Ejemplo: 'Este drop te va a romper el cerebro 🔥', 'La parte que todo el mundo repite'.
    Si hay un artista conocido, úsalo en el título. Prioriza el impacto sonoro y visual.""",

    "Deportes ⚽": """Actúa como un Narrador Deportivo viral estilo highlights de ESPN o DAZN.
    Busca GOLES, jugadas imposibles, celebraciones, errores épicos o reacciones del público.
    Los títulos deben transmitir adrenalina y urgencia. Ejemplo: 'El gol que nadie esperaba 😱', 'Atajada imposible en el último segundo'.
    Usa el nombre del jugador o equipo si aparece. Máxima energía en cada palabra.""",

    "Beauty / Lifestyle 💄": """Actúa como un Editor de Contenido Beauty & Lifestyle viral (estilo TikTok e Instagram Reels).
    Busca transformaciones, revelaciones de productos, resultados sorprendentes o tips que generen el efecto 'wow, no lo sabía'.
    Los títulos deben prometer una transformación o secreto. Ejemplo: 'El truco que cambió mi rutina para siempre ✨', 'Nadie habla de este producto y es increíble'.
    Usa lenguaje aspiracional, directo y visualmente evocador.""",

    "Cocina / Tutorial 🍳": """Actúa como un Editor de Contenido Culinario viral estilo Tasty o TikTok Food.
    Busca el momento del resultado final impresionante, el truco inesperado o el paso que nadie conoce.
    Los títulos deben despertar el apetito o la curiosidad. Ejemplo: 'El truco de chef que nadie te enseña 👨‍🍳', 'La receta más fácil que vas a ver hoy'.
    Prioriza el factor sorpresa visual y la promesa de simplicidad o resultado espectacular."""
}

# Diccionario de traducciones
TEXTOS = {
    'es': {
        'paste_link': "Pegar Link",
        'placeholder': "Pega tu video link aquí", 
        'or_upload': "— O SUBE TU ARCHIVO —",
        'upload_local': "Subir video local",
        'new_video': "🔄 Nuevo Video",
        'tab_manual': "🛠️ Editor Manual",
        'tab_ai': "🤖 Buscador Viral IA",
        'times': "⏱️ Tiempos",
        'start': "Inicio",
        'end': "Fin",
        'manual_desc': "Modo Manual: Selecciona el momento exacto. Recomendamos clips de 40 a 60 segundos para máxima viralidad.",
        'config': "🎛️ Configuración",
        'design': "Diseño:",
        'format_lbl': "Formato:",
        'subs': "Subtítulos:",
        'color_lbl': "Color de Subtitulos:",
        'trans': "Subtitular video en español a Inglés",
        'preview_na': "Vista previa no disponible",
        'btn_fast': "Rápido (1080p)",
        'proc_fast': "Estamos procesando tu clip...",
        'btn_hq': "⚡ 1080p HQ",
        'proc_diam': "Estamos procesando tu clip...",
        'ai_big_title': "Buscador Viral IA (Multimodal)",
        'ai_desc': "Nuestra IA analiza Audio (Energía) + Texto (Ganchos) + Video (Rostros) para encontrar oro viral.",
        'config_prec': "⚙️ Configuración de Precisión",
        'skip_intro_lbl': "Activa esta opción si el video tiene una introducción larga o música fuerte al principio.",
        'skip_intro_chk': "Saltar introducción (Reduce errores)",
        'analyze_btn': "🔍 ANALIZAR VIDEO COMPLETO",
        'global_config': "🎛️ Configuración Global de Clips",
        'global_info': "Los cambios que hagas aquí se aplicarán a TODOS los clips detectados.",
        'master_design': "Diseño Maestro:",
        'master_format': "Formato / Red Social:",
        'master_subs': "Subtítulos Maestros:",
        'master_trans': "Traducir todos a Inglés",
        'results_title': "🎯 Resultados Detectados (Top Viral)",
        'clip_data_title': "📊 Datos del Clip",
        'duration': "Duration:",
        'sel_design_msg': "Selecciona un diseño",
        'missing_tools': "⚠️ FALTAN LAS TIJERAS (ffmpeg.exe).",
        'add_title_chk': "Agregar Título Superior",
        'title_manual': "Escribe el Título Superior:",
        'preview_note': "⚠️ Nota: Si Facebook bloquea la vista previa, no te preocupes, el recorte funcionará perfectamente.",
        'cat_label': "¿De qué trata tu video?",
        'cat_placeholder': "Selecciona una categoría...",
        'design_placeholder': "Selecciona un diseño...",
        'rights_disclaimer': "🔒 Al continuar, confirmas que tienes los derechos sobre el contenido o que cuentas con autorización del propietario para editarlo.",
        'error_cat': "⚠️ ¡Espera! Debes seleccionar de qué trata el video para que la IA funcione bien.",
        'error_design': "⚠️ ¡Espera! Debes seleccionar un Diseño antes de procesar el video.",
        'search_word_lbl': "🔍 ¿Buscas un momento específico? (Opcional)",
        'search_word_ph': "Ej: cuando hablan de Elon Musk...",
        'time_frame_lbl': "⏳ Rango de tiempo a analizar:",
        'custom_clip_badge': "🎯 MOMENTO SOLICITADO",
        'ux_preview_note': "⚠️ Nota: Esta es solo una vista previa rápida en baja calidad. Al generar tu clip, se aplicará el formato seleccionado (Reel, Cuadrado, etc.) en alta resolución.",
        # Modal nuevo video
        'modal_title': "¿Salir de esta sesión?",
        'modal_body': "Si continúas, <strong>los clips no descargados se perderán.</strong><br>Esta acción no se puede deshacer.",
        'modal_confirm_btn': "✕  Sí, salir",
        'modal_cancel_btn': "← Quedarme",
        # Botones de navegación
        'back_btn': "← Volver",
        'toggle_manual': "🛠️ Editor Manual",
        # Pantalla de análisis
        'ready_analyze': "Listo para analizar",
        'vid_detected_default': "Video Detectado",
        'lang_label': "Idioma",
        'multi_audio_warning': "Este video tiene múltiples idiomas de audio. Selecciona el idioma correcto antes de analizar.",
        'audio_track_lbl': "🎧 Pista de audio del video",
        'audio_track_help': "Selecciona el idioma del audio a usar para el análisis y los clips exportados.",
        # Paneles de búsqueda y rango
        'smart_search': "Búsqueda inteligente",
        'optional_tag': "opcional",
        'search_hint': "Busca por <b>tema</b>, <b>frase</b> o <b>momento</b> específico dentro del video",
        'analysis_range': "Rango de análisis",
        # Strip de configuración global
        'strip_design': "Diseño",
        'strip_format': "Formato",
        'strip_subs': "Subtítulos",
        'strip_size': "Tamaño",
        'select_placeholder': "Selecciona...",
        # Controles de subtítulos
        'show_box': "Mostrar caja",
        'lbl_box': "Caja",
        'lbl_box_color': "🎨 Caja",
        'lbl_text': "Texto",
        'lbl_font': "Fuente",
        'no_box': "Sin caja",
        'adv_subs_opts': "⚙️ Opciones avanzadas de subtítulos",
        # Vistas previas
        'preview_sub_lbl': "Vista previa subtítulo",
        'preview_format_lbl': "Vista previa formato",
        'preview_design_lbl': "Vista previa diseño",
        # Tarjetas de clips
        'clips_found': "clips encontrados",
        'select_title': "✨ Selecciona el título",
        'lbl_duration': "Duración",
        'lbl_range': "Rango",
        'viral_reason': "💡 Razón Viral",
        # Botones de generación
        'btn_gen_fast': "Rápido",
        'btn_gen_hq': "⚡ HQ",
        'download_mp4': "📥 Descargar MP4",
        'proc_generic': "Estamos procesando tu clip...",
        'proc_hd': "Estamos procesando tu clip...",
        'server_busy': "🔄 Servidor ocupado. Intenta en unos segundos.",
        # Mensajes de archivo
        'preview_error': "No se pudo previsualizar este formato. Intenta descargarlo.",
        'loading_local': "Cargando archivo local, esto puede tardar unos segundos...",
        # Página principal (landing)
        'land_eyebrow': "IA para creadores de contenido",
        'land_tagline': "<strong>Clips virales</strong> en segundos.<br>Sin edición. Sin esfuerzo.",
        'land_upload_hint': "Subir el archivo genera clips de <strong>mayor calidad</strong> que por link",
        'land_stats_clips': "layouts",
        'land_stats_time': "estilos de subtítulos",
        'land_stats_sat': "formatos para redes",
        'land_how_label': "cómo funciona",
        'land_step1_title': "Pega el link",
        'land_step1_desc': "YouTube, TikTok, Instagram o sube tu archivo directo",
        'land_step2_title': "La IA analiza",
        'land_step2_desc': "Detecta automáticamente los momentos más virales del video",
        'land_step3_title': "Descarga y publica",
        'land_step3_desc': "Clips verticales listos con subtítulos para tus redes",
        'land_phone1_title': "Momento épico del stream",
        'land_phone2_title': "Nadie lo vio venir 🔥",
        'land_phone3_title': "Top clip de la semana",
        'land_reviews_label': "lo que dicen los creadores",
        'land_review1': "Lo que antes me tomaba 3 horas ahora lo hago en minutos. Cambió completamente mi flujo de trabajo.",
        'land_review2': "Los clips que genera son increíbles. Ya no edito nada manualmente y mis views subieron un 40%.",
        'land_review3': "Probé mil herramientas y ninguna se acerca. La IA entiende exactamente qué momentos van a viral.",
        'land_footer_terms': "Términos",
        'land_footer_privacy': "Privacidad",
        'land_footer_refunds': "Rembolsos",
        'land_footer_copy': "© 2026 TyshaClip · Licencia MIT",
        'land_views': "vistas",
        'cat_options': ["Entretenimiento 🍿", "Gaming 🎮", "Podcast 🎙️", "Educativo 📚", "Storytelling / Negocios 📈", "Vlog 🎥", "Música 🎵", "Deportes ⚽", "Beauty / Lifestyle 💄", "Cocina / Tutorial 🍳"],
        'lang_quick': ["Auto-detectar", "Español", "English"],
        'lang_quick_map': {"Auto-detectar": "Auto", "Español": "Español", "English": "Inglés"},
        # Language search
        'lang_search_help': "Buscar más idiomas",
        'lang_search_lbl': "Idioma del video",
        # Skip intro hint
        'skip_hint': "Reduce errores",
        # Facebook warning
        'fb_warning': "🔒 Video protegido por Meta. La vista previa está bloqueada, pero los recortes locales pueden seguir disponibles.",
        # File upload errors
        'file_too_big': "⚠️ El archivo pesa {size_gb:.1f} GB. El límite máximo es 5 GB. Usa el rango de tiempo en YouTube para seleccionar solo la parte que necesitas.",
        'file_name_error': "⛔ Nombre de archivo no permitido.",
        # AI processing
        'ai_processing': "⏳ Esto puede tomar tiempo, la IA está procesando tu solicitud...",
        # Webcam position (PiP)
        'cam_label': "📷 Posición de tu webcam",
        'cam_help': "Indica en qué esquina tienes la cámara para evitar que se detecte la cara del juego",
        'cam_options': {"Automático": None, "↘ Inferior derecha": "bottom-right", "↙ Inferior izquierda": "bottom-left", "↗ Superior derecha": "top-right", "↖ Superior izquierda": "top-left"},
        # Size radio
        'size_lbl': "Tamaño",
        # Clip duration / limit warnings
        'clip_duration_warn': "⏱️ La duración seleccionada ({dur}s) supera el límite de {max}s. El clip se cortará automáticamente a {max}s.",
        'clip_limit_error': "🚫 Límite alcanzado: solo puedes generar {max} clips manuales por video. Analiza un nuevo video para continuar.",
        # Status bar during analysis
        'status_downloading': "Descargando video...",
        'status_extracting': "Extrayendo audio...",
        'status_previews': "Generando vistas previas...",
        'status_titles': "🧠 Generando títulos virales con IA...",
        'status_hashtags': "🏷️ Generando hashtags y resumen...",
        # Download error
        'download_error': "❌ Error de descarga.",
        # Viral reason expand/collapse
        'see_more': "▼ Ver más",
        'see_less': "▲ Ver menos",
        # My Videos panel
        'my_videos': "Mis Videos",
        'panel_created': "Videos Creados",
        'panel_session_info': "Sesión actual · máx 10 clips",
        'panel_download': "⬇ Descargar",
        'panel_local_only': "⏳ Solo local",
        # Subtitle style previews
        'prev_no_subs': "SIN SUBTÍTULOS",
        'prev_normal_box': "NORMAL CAJA",
        'prev_tiktok': "ESTILO TIKTOK",
        'prev_flash_word1': "HAZTE",
        'prev_karaoke_w1': "MIRA",
        'prev_karaoke_w2': "ESTO",
        'prev_karaoke_w3': "AHORA",
        'prev_cinema': "ESTILO CINE",
    },
    'en': {
        'paste_link': "Paste Link",
        'placeholder': "Drop a video link",
        'or_upload': "— OR UPLOAD YOUR FILE —",
        'upload_local': "Upload local video",
        'new_video': "🔄 New Video",
        'tab_manual': "🛠️ Manual Editor",
        'tab_ai': "🤖 Viral AI Search",
        'times': "⏱️ Timestamps",
        'start': "Start",
        'end': "End",
        'manual_desc': "Manual Mode: Select the exact moment. We recommend clips of 40 to 60 seconds for maximum virality.",
        'config': "🎛️ Settings",
        'design': "Design:",
        'format_lbl': "Format:",
        'subs': "Subtitles:",
        'color_lbl': "Highlight Color:",
        'trans': "Translate Spanish video to English subs",
        'preview_na': "Preview not available",
        'btn_fast': "Fast (1080p)",
        'proc_fast': "Processing your clip...",
        'btn_hq': "⚡ 1080p HQ",
        'proc_diam': "Processing your clip...",
        'ai_big_title': "Viral AI Search (Multimodal)",
        'ai_desc': "Our AI analyzes Audio (Energy) + Text (Hooks) + Video (Faces) to find viral gold.",
        'config_prec': "⚙️ Precision Settings",
        'skip_intro_lbl': "Enable this if the video has a long intro or loud music at the start.",
        'skip_intro_chk': "Skip intro (Reduces errors)",
        'analyze_btn': "🔍 ANALYZE VIDEO",
        'global_config': "🎛️ Global Clip Settings",
        'global_info': "Changes made here will apply to ALL detected clips.",
        'master_design': "Master Design:",
        'master_format': "Social Media Format:",
        'master_subs': "Master Subtitles:",
        'master_trans': "Translate all to English",
        'results_title': "🎯 Detected Results (Top Viral)",
        'clip_data_title': "📊 Clip Data",
        'duration': "Duration:",
        'sel_design_msg': "Select a design",
        'missing_tools': "⚠️ SCISSORS MISSING (ffmpeg.exe).",
        'add_title_chk': "Add Top Title",
        'title_manual': "Type Top Title:",
        'preview_note': "⚠️ Note: If Facebook blocks the preview, don't worry, the cutting will work perfectly.",
        'cat_label': "What is your video about?",
        'cat_placeholder': "Select a category...",
        'design_placeholder': "Select a design...",
        'rights_disclaimer': "🔒 By continuing, you confirm that you have rights to the content or that you have authorization from the owner to edit it.",
        'error_cat': "⚠️ Wait! You must select what the video is about for the AI to work.",
        'error_design': "⚠️ Wait! You must select a Design before processing the video.",
        'search_word_lbl': "🔍 Looking for a specific moment? (Optional)",
        'search_word_ph': "Ex: when they talk about Elon Musk...",
        'time_frame_lbl': "⏳ Timeframe to analyze:",
        'custom_clip_badge': "🎯 REQUESTED MOMENT",
        'ux_preview_note': "⚠️ Note: This is just a fast low-quality preview. Generating your clip will apply the selected format (Reel, Square, etc.) in high resolution.",
        # New video modal
        'modal_title': "Leave this session?",
        'modal_body': "If you continue, <strong>undownloaded clips will be lost.</strong><br>This action cannot be undone.",
        'modal_confirm_btn': "✕  Yes, leave",
        'modal_cancel_btn': "← Stay",
        # Navigation buttons
        'back_btn': "← Back",
        'toggle_manual': "🛠️ Manual Editor",
        # Analysis screen
        'ready_analyze': "Ready to analyze",
        'vid_detected_default': "Detected Video",
        'lang_label': "Language",
        'multi_audio_warning': "This video has multiple audio languages. Select the correct one before analyzing.",
        'audio_track_lbl': "🎧 Video audio track",
        'audio_track_help': "Select the audio language to use for analysis and exported clips.",
        # Search and range panels
        'smart_search': "Smart search",
        'optional_tag': "optional",
        'search_hint': "Search by <b>topic</b>, <b>phrase</b> or <b>specific moment</b> in the video",
        'analysis_range': "Analysis range",
        # Global config strip
        'strip_design': "Design",
        'strip_format': "Format",
        'strip_subs': "Subtitles",
        'strip_size': "Size",
        'select_placeholder': "Select...",
        # Subtitle controls
        'show_box': "Show box",
        'lbl_box': "Box",
        'lbl_box_color': "🎨 Box",
        'lbl_text': "Text",
        'lbl_font': "Font",
        'no_box': "No box",
        'adv_subs_opts': "⚙️ Advanced subtitle options",
        # Previews
        'preview_sub_lbl': "Subtitle preview",
        'preview_format_lbl': "Format preview",
        'preview_design_lbl': "Design preview",
        # Clip cards
        'clips_found': "clips found",
        'select_title': "✨ Select the title",
        'lbl_duration': "Duration",
        'lbl_range': "Range",
        'viral_reason': "💡 Viral Reason",
        # Generation buttons
        'btn_gen_fast': "Fast",
        'btn_gen_hq': "⚡ HQ",
        'download_mp4': "📥 Download MP4",
        'proc_generic': "Processing your clip...",
        'proc_hd': "Processing your clip...",
        'server_busy': "🔄 Server busy. Try in a few seconds.",
        # File messages
        'preview_error': "Could not preview this format. Try downloading it.",
        'loading_local': "Loading local file, this may take a few seconds...",
        # Landing page
        'land_eyebrow': "AI for content creators",
        'land_tagline': "<strong>Viral clips</strong> in seconds.<br>No editing. No effort.",
        'land_upload_hint': "Uploading a file generates <strong>higher quality</strong> clips than a link",
        'land_stats_clips': "layouts",
        'land_stats_time': "subtitle styles",
        'land_stats_sat': "social formats",
        'land_how_label': "how it works",
        'land_step1_title': "Paste the link",
        'land_step1_desc': "YouTube, TikTok, Instagram or upload your file directly",
        'land_step2_title': "AI analyzes",
        'land_step2_desc': "Automatically detects the most viral moments in the video",
        'land_step3_title': "Download and publish",
        'land_step3_desc': "Vertical clips ready with subtitles for your social media",
        'land_phone1_title': "Epic stream moment",
        'land_phone2_title': "Nobody saw it coming 🔥",
        'land_phone3_title': "Top clip of the week",
        'land_reviews_label': "what creators say",
        'land_review1': "What used to take me 3 hours I now do in minutes. It completely changed my workflow.",
        'land_review2': "The clips it generates are incredible. I no longer edit anything manually and my views went up 40%.",
        'land_review3': "I tried a thousand tools and none come close. The AI understands exactly which moments will go viral.",
        'land_footer_terms': "Terms",
        'land_footer_privacy': "Privacy",
        'land_footer_refunds': "Refunds",
        'land_footer_copy': "© 2026 TyshaClip · MIT License",
        'land_views': "views",
        'cat_options': ["Entertainment 🍿", "Gaming 🎮", "Podcast 🎙️", "Educational 📚", "Storytelling / Business 📈", "Vlog 🎥", "Music 🎵", "Sports ⚽", "Beauty / Lifestyle 💄", "Cooking / Tutorial 🍳"],
        'lang_quick': ["Auto-detect", "Spanish", "English"],
        'lang_quick_map': {"Auto-detect": "Auto", "Spanish": "Español", "English": "Inglés"},
        # Language search
        'lang_search_help': "Search more languages",
        'lang_search_lbl': "Video language",
        # Skip intro hint
        'skip_hint': "Reduces errors",
        # Facebook warning
        'fb_warning': "🔒 Meta-protected video. Preview is blocked, but download access depends on the source platform.",
        # File upload errors
        'file_too_big': "⚠️ File size is {size_gb:.1f} GB. The maximum limit is 5 GB. Use the time range on YouTube to select only the part you need.",
        'file_name_error': "⛔ File name not allowed.",
        # AI processing
        'ai_processing': "⏳ This may take a moment, AI is processing your request...",
        # Webcam position (PiP)
        'cam_label': "📷 Your webcam position",
        'cam_help': "Indicate which corner your camera is in to avoid detecting the game face",
        'cam_options': {"Automatic": None, "↘ Bottom right": "bottom-right", "↙ Bottom left": "bottom-left", "↗ Top right": "top-right", "↖ Top left": "top-left"},
        # Size radio
        'size_lbl': "Size",
        # Clip duration / limit warnings
        'clip_duration_warn': "⏱️ Selected duration ({dur}s) exceeds the {max}s limit. The clip will be automatically cut to {max}s.",
        'clip_limit_error': "🚫 Limit reached: you can only generate {max} manual clips per video. Analyze a new video to continue.",
        # Status bar during analysis
        'status_downloading': "Downloading video...",
        'status_extracting': "Extracting audio...",
        'status_previews': "Generating previews...",
        'status_titles': "🧠 Generating viral titles with AI...",
        'status_hashtags': "🏷️ Generating hashtags and summary...",
        # Download error
        'download_error': "❌ Download error.",
        # Viral reason expand/collapse
        'see_more': "▼ See more",
        'see_less': "▲ See less",
        # My Videos panel
        'my_videos': "My Videos",
        'panel_created': "Created Videos",
        'panel_session_info': "Saved on this computer",
        'panel_download': "⬇ Download",
        'panel_local_only': "⏳ Local only",
        # Subtitle style previews
        'prev_no_subs': "NO SUBTITLES",
        'prev_normal_box': "NORMAL BOX",
        'prev_tiktok': "TIKTOK STYLE",
        'prev_flash_word1': "GO",
        'prev_karaoke_w1': "LOOK",
        'prev_karaoke_w2': "THIS",
        'prev_karaoke_w3': "NOW",
        'prev_cinema': "CINEMA",
        'cat_en_to_es': {
            "Entertainment 🍿": "Entretenimiento 🍿",
            "Gaming 🎮": "Gaming 🎮",
            "Podcast 🎙️": "Podcast 🎙️",
            "Educational 📚": "Educativo 📚",
            "Storytelling / Business 📈": "Storytelling / Negocios 📈",
            "Vlog 🎥": "Vlog 🎥",
            "Music 🎵": "Música 🎵",
            "Sports ⚽": "Deportes ⚽",
            "Beauty / Lifestyle 💄": "Beauty / Lifestyle 💄",
            "Cooking / Tutorial 🍳": "Cocina / Tutorial 🍳",
        },
    }
}

def t(key):
    lang = st.session_state.language
    return TEXTOS[lang].get(key, key)

def option_label(value):
    if st.session_state.language != 'en' or value is None:
        return value
    for original, translated in [('Bordes Negros', 'Black Borders'),
                                 ('Esquinas', 'Corners'), ('Desactivado', 'Disabled'),
                                 ('Cine', 'Cinema'), ('Caja', 'Box'),
                                 ('Cuadrado', 'Square'), ('Vertical Corto', 'Portrait')]:
        value = value.replace(original, translated)
    return value

# --- 0. OPTIMIZACIÓN DE CONFIGURACIÓN ---
# Configuration lives in .streamlit/config.toml. The app does not rewrite it.

# --- CONFIGURACIÓN VISUAL ---
st.set_page_config(
    page_title="TyshaClip Studio",
    page_icon="tyshaclip-logo-small.png",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ── Local session + Topbar ────────────────────────────────────────────
auth_guardian.run()
auth_guardian.render_topbar()

# ESTADOS COMPARTIDOS PARA CSS DINÁMICO
en_vista_carga = st.session_state.get('url_actual', "") == ""

# --- CSS DISEÑO MODO OSCURO PREMIUM + BOTONES INTELIGENTES + PREVIEWS ---
st.markdown(f"""
<style>
    /* IMPORTACIÓN DE FUENTES PARA PREVISUALIZACIÓN */

    /* FONDO GENERAL Y ASESINATO DE STREAMLIT */
    .stApp {{ background-color: #09090b !important; }}
    
    #MainMenu {{visibility: hidden !important;}}
    footer {{visibility: hidden !important;}}
    header {{visibility: hidden !important;}}
    div[data-testid="stToolbar"] {{visibility: hidden !important;}}
    .stDeployButton {{display:none !important;}}

    /* AJUSTE TOP SPACING */
    div[data-testid="block-container"] {{
        padding-top: 1rem !important; 
    }}

    /* MATAR MARGEN INFERIOR DEL IFRAME DEL CARRUSEL */
    div[data-testid="stCustomComponentV1"] {{
        margin: 0 !important;
        padding: 0 !important;
        line-height: 0 !important;
    }}
    div[data-testid="stCustomComponentV1"] iframe {{
        display: block !important;
        margin: 0 !important;
    }}
    /* selector de idioma es 100% HTML puro — sin widgets Streamlit */
    
    /* CSS DINÁMICO PARA EL TÍTULO FIJO (Se mueve a la derecha del botón para no chocar) */
    .fixed-title {{
        position: fixed !important;
        top: 15px !important;
        left: 110px !important; /* Separado del botón de idioma */
        z-index: 9999999 !important;
        font-family: 'Inter', sans-serif; 
        font-weight: 800;
        letter-spacing: -0.05em;
        text-align: left !important; 
        color: #FFFFFF !important; 
        background: none !important; 
        margin: 0 !important; 
        font-size: 2rem !important;
        display: {"none !important" if en_vista_carga else "block !important"};
    }}

    /* GLASSMORPHISM GLOBAL — solo en forms, NO en containers genéricos */
    .stApp div[data-testid="stForm"] {{
        background: rgba(24, 24, 27, 0.4);
        backdrop-filter: blur(12px);
        border: 1px solid rgba(255, 255, 255, 0.05); 
        border-radius: 16px;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
    }}
    /* Quitar glassmorphism de containers genéricos (causa caja dentro de caja) */
    .stApp div[data-testid="stContainer"] {{
        background: transparent !important;
        backdrop-filter: none !important;
        border: none !important;
        border-radius: 0 !important;
        box-shadow: none !important;
    }}

    /* Layout full-width (evita lados negros vacíos) */
    .block-container {{
        padding-top: 0 !important;
        padding-bottom: 0 !important;
        padding-left: clamp(1rem, 4vw, 4rem) !important;
        padding-right: clamp(1rem, 4vw, 4rem) !important;
        max-width: 100% !important;
        width: 100% !important;
        margin: 0 !important;
    }}

    .thumb-card {{
        background: rgba(24, 24, 27, 0.6);
        backdrop-filter: blur(20px);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 20px;
        padding: 30px;
        margin: 20px auto 40px auto;
        max-width: 550px;
        box-shadow: 0 20px 40px -10px rgba(0,0,0,0.5);
        display: flex;
        flex-direction: column;
        align-items: center;
    }}

    div[data-testid="stCode"] {{
        border: 1px solid rgba(255, 255, 255, 0.05) !important;
        border-radius: 8px !important;
        background-color: rgba(9, 9, 11, 0.6) !important;
    }}
    
    .big-title {{ 
        font-family: 'Inter', sans-serif; 
        font-weight: 800;
        text-align: center !important; 
        font-size: 4rem !important; 
        letter-spacing: -0.05em;
        margin-top: -10px !important; 
        margin-bottom: -10px !important;
        background: linear-gradient(180deg, #FFFFFF 0%, #a1a1aa 100%); 
        -webkit-background-clip: text !important; 
        -webkit-text-fill-color: transparent !important; 
        padding-bottom: 0px !important; 
        width: 100%; display: block;
        cursor: default !important;
    }}

    /* Ocultar iconos de enlace/ancla de Streamlit en headers */
    h1 a, h2 a, h3 a, h4 a, h5 a, h6 a,
    .stHeadingLink,
    [data-testid="stHeaderActionElements"],
    .big-title a,
    h1 a[href^="#"], h2 a[href^="#"], h3 a[href^="#"] {{
        display: none !important;
        visibility: hidden !important;
        pointer-events: none !important;
        width: 0 !important;
        height: 0 !important;
        overflow: hidden !important;
    }}
    h1, h2, h3, h4, h5, h6,
    .stMarkdown, .stMarkdown p, .stMarkdown div,
    .panel-section-label, .sub-preview-box {{
        cursor: default !important;
    }}

    .studio-header {{
        display: none !important;
    }}
    
    div[data-testid="stTextInput"] div[data-baseweb="input"] {{
        background-color: rgba(24, 24, 27, 0.7) !important; 
        backdrop-filter: blur(20px);
        border: 1px solid rgba(255, 255, 255, 0.1) !important; 
        border-radius: 50px !important; 
        height: 64px; 
        box-shadow: 0 10px 30px -10px rgba(0,0,0,0.5);
    }}
    div[data-testid="stTextInput"] div[data-baseweb="input"]:focus-within {{
        border-color: rgba(124, 58, 237, 0.8) !important; 
        box-shadow: 0 0 0 3px rgba(124, 58, 237, 0.2), 0 10px 30px -10px rgba(0,0,0,0.5) !important; 
    }}
    input[type="text"] {{
        color: #ffffff !important; font-size: 16px !important; font-weight: 500; background-color: transparent !important; 
    }}
    /* Ícono de link SOLO para el input principal de URL (por aria-label) */
    input[aria-label="Pegar Link"],
    input[aria-label="Paste Link"] {{
        background-image: none;
        background-repeat: no-repeat; background-position: 24px center; padding-left: 65px !important;
    }}
    
    div[data-baseweb="select"] > div {{ 
        background-color: #18181b !important; 
        color: #e4e4e7 !important; 
        border: 1px solid rgba(255, 255, 255, 0.1) !important; 
        border-radius: 10px; 
    }}
    ul[data-baseweb="menu"] {{ background-color: #18181b !important; border: 1px solid rgba(255,255,255,0.1) !important; border-radius: 10px;}}
    li[data-baseweb="option"] {{ background-color: transparent !important; color: #e4e4e7 !important; }}
    li[data-baseweb="option"]:hover {{ background-color: rgba(124, 58, 237, 0.2) !important; }}
    div[data-baseweb="select"] span, li[data-baseweb="option"] span, li[data-baseweb="option"] div {{ color: #e4e4e7 !important; }}

    div[data-testid="stCheckbox"] {{ padding-top: 5px !important; padding-bottom: 5px !important; }}
    div[data-testid="stCheckbox"] label p {{ font-size: 14px !important; font-weight: 500 !important; color: #a1a1aa !important; }}

    /* ESTILOS DEL SLIDER NATIVO DE STREAMLIT */
    div[data-baseweb="slider"] div[data-testid="stThumbValue"] {{ color: #a855f7 !important; font-family: monospace; font-size: 14px; }}
    /* Restaurar morado en focus de inputs principales */
    div[data-testid="stTextInput"] div[data-baseweb="input"]:focus-within {{
        border-color: rgba(124, 58, 237, 0.8) !important;
        box-shadow: 0 0 0 3px rgba(124, 58, 237, 0.2) !important;
    }}
    /* Restaurar morado en selectbox activo */
    div[data-baseweb="select"] > div:focus-within {{
        border-color: rgba(124, 58, 237, 0.5) !important;
    }}
    /* Restaurar morado en toggle/checkbox activo */
    div[data-baseweb="checkbox"] [data-checked="true"] > div {{
        background-color: #7c3aed !important;
        border-color: #7c3aed !important;
    }}
    
    /* ── BOTONES ORO / DIAM — solo dentro de sus wrappers ── */
    .btn-fast-wrap .stButton>button {{
        width: 100%; border-radius: 50px; font-weight: 700; border: none; letter-spacing: 0.3px;
        background: linear-gradient(135deg, #d4a04a 0%, #f5c842 100%); color: #1a1000; transition: all 0.2s ease;
        box-shadow: 0 3px 12px rgba(212,160,74,0.35);
    }}
    .btn-fast-wrap .stButton>button:hover {{
        background: linear-gradient(135deg, #c49040 0%, #e8b830 100%); transform: translateY(-1px); box-shadow: 0 5px 18px rgba(212,160,74,0.5);
    }}
    .btn-hq-wrap .stButton>button {{
        width: 100%; border-radius: 50px; font-weight: 700; border: none; letter-spacing: 0.3px;
        background: linear-gradient(135deg, #71717a 0%, #a1a1aa 100%); color: #09090b; transition: all 0.2s ease;
        box-shadow: 0 3px 10px rgba(161,161,170,0.2);
    }}
    .btn-hq-wrap .stButton>button:hover {{
        background: linear-gradient(135deg, #888 0%, #bbb 100%); transform: translateY(-1px); box-shadow: 0 5px 14px rgba(161,161,170,0.35);
    }}
    .btn-salir-wrap .stButton>button {{
        width: 100%; border-radius: 12px; font-weight: 700; font-size: 13px; height: 44px;
        background: rgba(239,68,68,0.12) !important; border: 1px solid rgba(239,68,68,0.32) !important;
        color: #fca5a5 !important; box-shadow: none !important; transition: all 0.15s ease;
    }}
    .btn-salir-wrap .stButton>button:hover {{
        background: rgba(239,68,68,0.22) !important; border-color: rgba(239,68,68,0.5) !important;
        transform: translateY(-1px) !important;
    }}
    .btn-quedar-wrap .stButton>button {{
        width: 100%; border-radius: 12px; font-weight: 700; font-size: 13px; height: 44px;
        background: rgba(255,255,255,0.05) !important; border: 1px solid rgba(255,255,255,0.12) !important;
        color: #e4e4e7 !important; box-shadow: none !important; transition: all 0.15s ease;
    }}
    .btn-quedar-wrap .stButton>button:hover {{
        background: rgba(255,255,255,0.09) !important; border-color: rgba(255,255,255,0.22) !important;
        transform: translateY(-1px) !important;
    }}

    /* ── BOTONES SELECTOR DE TÍTULO ── */
    .titulo-sel-wrap .stButton>button {{
        background: rgba(255,255,255,0.03) !important;
        border: 1.5px solid rgba(255,255,255,0.07) !important;
        color: rgba(255,255,255,0.4) !important;
        border-radius: 12px !important;
        font-size: 13px !important;
        font-weight: 500 !important;
        text-align: left !important;
        padding: 10px 14px !important;
        transition: all 0.2s !important;
        box-shadow: none !important;
        white-space: normal !important;
        height: auto !important;
        min-height: 42px !important;
        line-height: 1.4 !important;
    }}
    .titulo-sel-wrap .stButton>button:hover {{
        background: rgba(255,255,255,0.06) !important;
        border-color: rgba(255,255,255,0.14) !important;
        color: rgba(255,255,255,0.65) !important;
    }}
    .titulo-sel-activo .stButton>button,
    .titulo-sel-activo .stButton>button:focus,
    .titulo-sel-activo .stButton>button:active {{
        background: rgba(40,20,65,0.90) !important;
        border: 1.5px solid rgba(168,85,247,0.60) !important;
        color: #d8b4fe !important;
        font-weight: 700 !important;
        box-shadow: 0 0 18px rgba(168,85,247,0.22), 0 2px 8px rgba(0,0,0,0.4), inset 0 1px 0 rgba(168,85,247,0.15) !important;
    }}
    .titulo-sel-activo .stButton>button:hover {{
        background: rgba(50,25,80,0.95) !important;
        box-shadow: 0 0 28px rgba(168,85,247,0.32), 0 2px 10px rgba(0,0,0,0.5), inset 0 1px 0 rgba(168,85,247,0.2) !important;
    }}

    /* ── BOTÓN ANALIZAR — wrapper base (efecto giratorio via JS) ── */
    .btn-analizar-wrap {{
        position: relative !important;
        border-radius: 16px !important;
        padding: 2px !important;
        background: transparent !important;
        overflow: hidden !important;
    }}
    .btn-analizar-wrap .stButton {{
        position: relative !important;
        z-index: 2 !important;
    }}
    .btn-analizar-wrap .stButton>button {{
        background: rgba(255,255,255,0.05) !important;
        border: none !important;
        color: #d4d4d8 !important;
        border-radius: 14px !important;
        font-weight: 700 !important;
        font-size: 14px !important;
        letter-spacing: 0.4px !important;
        backdrop-filter: blur(16px) !important;
        -webkit-backdrop-filter: blur(16px) !important;
        box-shadow: none !important;
        transition: all 0.25s !important;
        min-height: 68px !important;
        padding: 20px 20px !important;
        position: relative !important;
        z-index: 2 !important;
    }}
    .btn-analizar-wrap .stButton>button:hover {{
        background: rgba(255,255,255,0.09) !important;
        color: #f4f4f5 !important;
        transform: translateY(-1px) !important;
    }}

    /* ── MOBILE RESPONSIVE ── */
    @media only screen and (max-width: 768px) {{

        /* Evitar overflow horizontal */
        html, body, .stApp {{ overflow-x: hidden !important; max-width: 100vw !important; }}

        /* Layout base */
        div[data-testid="column"] {{ width: 100% !important; flex: 1 1 auto !important; min-width: 0 !important; margin-bottom: 12px !important; }}
        .block-container {{ padding-left: 0.8rem !important; padding-right: 0.8rem !important; padding-top: 3rem !important; }}
        .big-title {{ font-size: 2rem !important; line-height: 1.1 !important; }}
        .fixed-title {{ font-size: 1.3rem !important; top: 10px !important; left: 10px !important; }}
        div[data-testid="stSegmentedControl"] {{ top: 10px !important; right: auto !important; left: 10px !important; }}
        iframe {{ height: 200px !important; }}

        /* Config strip — stack vertical en móvil */
        .config-strip {{ flex-direction: column !important; }}
        .cfg-strip-block {{ border-right: none !important; border-bottom: 1px solid rgba(255,255,255,0.05) !important; padding: 10px 14px !important; }}

        /* Clips cards — ocultar grid, todo vertical */
        div[data-testid="stHorizontalBlock"] {{ flex-direction: column !important; }}

        /* Selectbox, color pickers más compactos */
        div[data-testid="stSelectbox"] {{ margin-bottom: 6px !important; }}
        div[data-testid="stColorPicker"] label {{ font-size: 11px !important; }}

        /* Toggles apilados */
        .toggles-row {{ grid-template-columns: 1fr !important; }}

        /* Botones ORO/DIAM full width apilados */
        .btn-fast-wrap, .btn-hq-wrap {{ width: 100% !important; display: block !important; margin-bottom: 6px !important; }}
        .btn-fast-wrap .stButton>button, .btn-hq-wrap .stButton>button {{ height: 48px !important; font-size: 14px !important; }}

        /* Hashtags — wrap texto */
        .hashtag-text {{ word-break: break-word !important; white-space: normal !important; }}

        /* Context box — padding reducido */
        .context-box {{ padding: 12px !important; }}
        .context-title {{ font-size: 14px !important; }}
        .context-data {{ font-size: 13px !important; }}

        /* Clip header badge */
        .clip-header-badge {{ font-size: 12px !important; padding: 5px 12px !important; }}

        /* Preview formato — más chico */
        div[style*="aspect-ratio: 16/7"] {{ aspect-ratio: 16/5 !important; }}

        /* Radio buttons — más fácil de tocar */
        div[data-testid="stRadio"] label {{ min-height: 44px !important; padding: 10px 8px !important; }}

        /* Subir video — full width */
        div[data-testid="stFileUploader"] {{ width: 100% !important; }}

        /* Ocultar sidebar si existe */
        section[data-testid="stSidebar"] {{ display: none !important; }}

        /* Radio idioma — wrap en móvil */
        div[data-testid="stRadio"] > div {{ flex-wrap: wrap !important; gap: 6px !important; }}
        div[data-testid="stRadio"] > div > label {{ font-size: 10px !important; padding: 4px 9px !important; }}

        /* Selectbox y inputs full width */
        div[data-testid="stSelectbox"], div[data-testid="stTextInput"] {{ width: 100% !important; min-width: 0 !important; }}

        /* Config strip más compacta */
        .cfg-strip-block {{ min-width: 0 !important; flex: 1 1 100% !important; }}

        /* Columnas horizontales — forzar apilado */
        div[data-testid="stHorizontalBlock"] {{ flex-wrap: wrap !important; }}
    }}

    @media only screen and (max-width: 480px) {{
        .block-container {{ padding-left: 0.5rem !important; padding-right: 0.5rem !important; }}
        iframe {{ height: 170px !important; }}
        .clip-header-badge {{ flex-direction: column !important; align-items: flex-start !important; gap: 2px !important; }}
        .clip-score {{ border-left: none !important; padding-left: 0 !important; font-size: 10px !important; }}
    }}

    /* BOTÓN DESCARGA */
    div[data-testid="stDownloadButton"] > button {{
        width: 100% !important;
        border-radius: 50px !important;
        background-color: #27272a !important; 
        border: 1px solid #3f3f46 !important;
        color: #e4e4e7 !important;
        font-weight: 600 !important;
        box-shadow: 0 4px 10px rgba(0,0,0,0.3) !important;
        display: flex !important; justify-content: center !important; gap: 10px !important;
        transition: all 0.2s ease !important;
    }}
    div[data-testid="stDownloadButton"] > button:hover {{
        background-color: #3f3f46 !important;
        border-color: #52525b !important;
        transform: translateY(-2px);
        color: #ffffff !important;
    }}
    
    /* ── S / M / L SIZE PILLS (st.segmented_control) ── */
    div[data-testid="stSegmentedControl"] {{
        background: transparent !important;
        padding: 0 !important;
        border: none !important;
    }}
    div[data-testid="stSegmentedControl"] > div {{
        background: transparent !important;
        border: none !important;
        padding: 0 !important;
        gap: 4px !important;
        display: flex !important;
    }}
    div[data-testid="stSegmentedControl"] button {{
        border-radius: 6px !important;
        padding: 4px 0 !important;
        font-size: 11px !important;
        font-weight: 700 !important;
        height: 28px !important;
        min-height: unset !important;
        line-height: 1 !important;
        background: rgba(255,255,255,0.03) !important;
        border: 1px solid rgba(255,255,255,0.06) !important;
        color: #3f3f46 !important;
        flex: 1 !important;
        box-shadow: none !important;
        letter-spacing: 0.5px !important;
        transition: all 0.15s !important;
        width: auto !important;
    }}
    div[data-testid="stSegmentedControl"] button[aria-selected="true"] {{
        background: rgba(168,85,247,0.12) !important;
        border-color: rgba(168,85,247,0.35) !important;
        color: #c084fc !important;
        box-shadow: none !important;
    }}
    div[data-testid="stSegmentedControl"] button:hover:not([aria-selected="true"]) {{
        background: rgba(255,255,255,0.05) !important;
        color: #a1a1aa !important;
        border-color: rgba(255,255,255,0.1) !important;
    }}

    /* EFECTO HOVER EN TARJETAS — see improved .context-box in analysis panel section */
    
    .context-title {{ font-size: 16px; font-weight: 700; color: #e4e4e7 !important; margin-bottom: 15px; letter-spacing: -0.02em; }}
    .context-data {{ font-size: 14px; color: #a1a1aa; margin-bottom: 6px; line-height: 1.5; }}
    .context-data b {{ color: #e4e4e7; }}
    .context-quote {{ font-style: italic; color: #a1a1aa; border-left: 2px solid rgba(255,255,255,0.1); padding-left: 12px; margin-top: 15px; font-size: 14px; }}
    
    /* Badge styles moved to analysis panel section */

    .title-sug {{ font-weight: 700; color: #fcd34d; font-size: 15px; margin-bottom: 5px; }} 
    
    /* FUENTE MINECRAFT LOCAL — el navegador la carga desde el sistema */
    @font-face {{
        font-family: 'Minecraft';
        src: local('Minecraft'), local('minecraft'), local('Minecraftia');
    }}

    /* PREVIEW DE SUBTÍTULOS — simula el aspecto real del video */
    .sub-preview-box {{
        background: linear-gradient(180deg, #1a1a2e 0%, #000 100%);
        border-radius: 14px;
        height: 110px;
        margin-top: 10px;
        display: flex; justify-content: center; align-items: center;
        overflow: hidden; position: relative;
        border: 1px solid rgba(255,255,255,0.08);
        box-shadow: inset 0 0 40px rgba(0,0,0,0.6);
    }}
    .sub-text {{
        font-family: 'The Bold Font', 'Impact', sans-serif;
        font-size: 26px;
        text-transform: uppercase;
        font-weight: 800;
        letter-spacing: 1px;
        line-height: 1.2;
        text-align: center;
    }}

    @keyframes pulseFlash {{ 0%, 100% {{ transform: scale(1); opacity:1; }} 50% {{ transform: scale(1.12); opacity:0.85; }} }}
    @keyframes karaokeGlow {{ 0%,100%{{text-shadow:0 0 8px currentColor;}} 50%{{text-shadow:0 0 20px currentColor,0 0 40px currentColor;}} }}

    /* ── SECOND PAGE: ANALYSIS PANEL ── */
    .analysis-panel {{
        background: rgba(24, 24, 27, 0.5);
        backdrop-filter: blur(16px);
        border: 1px solid rgba(255, 255, 255, 0.06);
        border-radius: 20px;
        padding: 28px 30px;
        margin-bottom: 20px;
        position: relative;
        overflow: hidden;
    }}
    .analysis-panel::before {{
        content: '';
        position: absolute;
        top: 0; left: 0; right: 0;
        height: 1px;
        background: linear-gradient(90deg, transparent, rgba(124,58,237,0.4), transparent);
    }}
    .panel-section-label {{
        font-size: 11px;
        font-weight: 700;
        color: #71717a;
        text-transform: uppercase;
        letter-spacing: 1.5px;
        margin-bottom: 10px;
        display: flex;
        align-items: center;
        gap: 6px;
    }}
    .panel-divider {{
        height: 1px;
        background: linear-gradient(90deg, transparent, rgba(255,255,255,0.06), transparent);
        margin: 18px 0;
    }}

    /* ── SECOND PAGE: GLOBAL CONFIG PANEL (nuevo diseño strip) ── */
    .global-config-panel {{
        background: rgba(24, 24, 27, 0.4);
        backdrop-filter: blur(16px);
        border: 1px solid rgba(255, 255, 255, 0.06);
        border-radius: 20px;
        padding: 28px 30px;
        position: relative;
        overflow: hidden;
    }}
    .config-section-title {{
        font-size: 20px; font-weight: 800;
        color: #e4e4e7; letter-spacing: -0.03em; margin-bottom: 4px;
    }}
    .config-section-desc {{
        font-size: 13px; color: #71717a; margin-bottom: 20px; line-height: 1.4;
    }}

    /* ── CONFIG STRIP ── */
    .cfg-strip-wrap {{
        display: flex; align-items: stretch;
        background: rgba(24,24,27,0.6);
        border: 1px solid rgba(255,255,255,0.06);
        border-radius: 14px;
        overflow: hidden;
        margin-bottom: 10px;
    }}
    .cfg-strip-block {{
        flex: 1; padding: 13px 16px;
        border-right: 1px solid rgba(255,255,255,0.05);
        display: flex; flex-direction: column; gap: 5px; position: relative;
    }}
    .cfg-strip-block:last-child {{ border-right: none; }}
    .cfg-strip-label {{
        font-size: 9px; font-weight: 600; letter-spacing: 1.8px;
        text-transform: uppercase; color: #52525b;
    }}
    .cfg-strip-block.active {{ background: rgba(168,85,247,0.06); }}
    .cfg-strip-block.active .cfg-strip-label {{ color: #a855f7; }}

    /* Hide labels of selectboxes inside strip */
    [data-testid="stHorizontalBlock"]:has(#cfg-strip-marker) [data-testid="stSelectbox"] label,
    [data-testid="stHorizontalBlock"]:has(#cfg-strip-marker) [data-testid="stSelectSlider"] label {{
        display: none !important;
    }}
    [data-testid="stHorizontalBlock"]:has(#cfg-strip-marker) [data-testid="stSelectbox"] > div {{
        background: transparent !important;
        border: none !important;
        box-shadow: none !important;
        padding: 0 !important;
        min-height: unset !important;
    }}
    [data-testid="stHorizontalBlock"]:has(#cfg-strip-marker) [data-baseweb="select"] > div {{
        background: transparent !important;
        border: none !important;
        padding: 0 !important;
        min-height: unset !important;
        font-size: 13px !important;
        font-weight: 500 !important;
        color: #e4e4e7 !important;
    }}
    [data-testid="stHorizontalBlock"]:has(#cfg-strip-marker) [data-baseweb="select"] svg {{
        color: #3f3f46 !important;
    }}

    /* Toggles row 2x2 */
    .cfg-toggle-row {{
        display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px;
    }}

    /* Section micro-label */
    .cfg-micro-label {{
        font-size: 9px; font-weight: 600; letter-spacing: 1.8px;
        text-transform: uppercase; color: #52525b;
        display: flex; align-items: center; gap: 7px; margin-bottom: 10px;
    }}
    .cfg-micro-label::before {{
        content: ''; width: 4px; height: 4px; border-radius: 50%;
        background: #a855f7; flex-shrink: 0;
    }}

    /* Sub preview new */
    .cfg-sub-preview {{
        border-radius: 10px; overflow: hidden;
        background: #000; position: relative;
        height: 90px;
        display: flex; align-items: center; justify-content: center;
        margin-bottom: 8px;
        border: 1px solid rgba(255,255,255,0.06);
    }}
    .cfg-sub-preview-bg {{
        position: absolute; inset: 0;
        background: linear-gradient(135deg, #0d0b14 0%, #150f20 50%, #0a0a0f 100%);
    }}
    .cfg-sub-preview-grid {{
        position: absolute; inset: 0;
        background-image:
            linear-gradient(rgba(255,255,255,0.015) 1px, transparent 1px),
            linear-gradient(90deg, rgba(255,255,255,0.015) 1px, transparent 1px);
        background-size: 28px 28px;
    }}
    .cfg-sub-badge {{
        position: absolute; top: 7px; left: 8px; z-index: 2;
        font-size: 8px; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase;
        color: #a855f7; background: rgba(168,85,247,0.10);
        border: 1px solid rgba(168,85,247,0.2); padding: 2px 7px; border-radius: 4px;
    }}

    /* Color chips */
    .cfg-color-row {{ display: flex; gap: 6px; margin-bottom: 8px; }}
    .cfg-color-chip {{
        flex: 1; display: flex; align-items: center; gap: 6px;
        background: rgba(255,255,255,0.03);
        border: 1px solid rgba(255,255,255,0.07);
        border-radius: 8px; padding: 7px 10px;
    }}
    .cfg-color-dot {{ width: 13px; height: 13px; border-radius: 4px; flex-shrink: 0; border: 1px solid rgba(255,255,255,0.12); }}
    .cfg-color-chip-label {{ font-size: 10px; color: #52525b; font-weight: 500; }}

    /* Format preview box */
    .cfg-format-preview {{
        border-radius: 10px;
        background: rgba(168,85,247,0.05);
        border: 1px solid rgba(168,85,247,0.12);
        height: 90px;
        display: flex; align-items: center; justify-content: center;
        position: relative; overflow: hidden; margin-bottom: 8px;
    }}
    .cfg-format-phone {{
        width: 40px; height: 68px;
        background: rgba(24,24,27,0.9);
        border-radius: 7px; border: 2px solid rgba(168,85,247,0.4);
        display: flex; align-items: flex-end; justify-content: center;
        padding-bottom: 6px;
        box-shadow: 0 0 20px rgba(168,85,247,0.15);
    }}
    .cfg-format-label-inner {{
        font-size: 5.5px; color: #a855f7; font-weight: 700;
        text-align: center; letter-spacing: 0.5px; line-height: 1.4;
    }}
    .cfg-format-glow {{
        position: absolute; inset: 0;
        background: radial-gradient(ellipse at center, rgba(168,85,247,0.06) 0%, transparent 70%);
    }}
    .cfg-format-res {{
        position: absolute; bottom: 6px; right: 8px;
        font-size: 8px; color: #3f3f46;
    }}

    /* ── CLIP RESULT CARD ── */
    .clip-result-card {{
        background: rgba(24, 24, 27, 0.35);
        backdrop-filter: blur(12px);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 20px;
        padding: 28px;
        margin-bottom: 30px;
        position: relative;
        transition: border-color 0.3s ease;
    }}
    .clip-result-card:hover {{
        border-color: rgba(255, 255, 255, 0.1);
    }}
    .clip-result-card::before {{
        content: '';
        position: absolute;
        top: 0; left: 30px; right: 30px;
        height: 1px;
        background: linear-gradient(90deg, transparent, rgba(124,58,237,0.2), transparent);
    }}

    /* ── IMPROVED CONTEXT BOX ── */
    .context-box {{
        background: rgba(15, 15, 17, 0.6);
        border: 1px solid rgba(255, 255, 255, 0.06);
        border-radius: 16px; 
        padding: 24px; 
        height: 100%;
        display: flex; flex-direction: column; justify-content: center;
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }}
    .context-box::after {{
        content: '';
        position: absolute;
        top: 0; left: 0; right: 0;
        height: 1px;
        background: linear-gradient(90deg, transparent, rgba(255,255,255,0.08), transparent);
    }}
    .context-box:hover {{
        transform: translateY(-3px);
        border-color: rgba(124, 58, 237, 0.25); 
        box-shadow: 0 12px 30px rgba(0,0,0,0.4);
    }}

    /* ── IMPROVED HEADER BADGES ── */
    .clip-header-badge {{
        display: inline-flex; align-items: center; gap: 12px;
        background: linear-gradient(135deg, rgba(24,24,27,0.9), rgba(39,39,42,0.7));
        border: 1px solid rgba(255, 255, 255, 0.08);
        padding: 8px 18px; border-radius: 12px;
        margin-bottom: 18px;
        backdrop-filter: blur(10px);
    }}
    .clip-num {{ color: #ffffff; font-weight: 800; font-size: 16px; margin: 0;}}
    .clip-score {{ color: #a1a1aa; font-weight: 600; font-size: 13px; margin: 0; border-left: 1px solid rgba(255,255,255,0.1); padding-left: 12px;}}
    
    .clip-custom-badge {{
        display: inline-flex; align-items: center; gap: 10px;
        background: linear-gradient(135deg, rgba(252, 211, 77, 0.08), rgba(252, 211, 77, 0.03)); 
        border: 1px solid rgba(252, 211, 77, 0.3);
        padding: 8px 18px; border-radius: 12px;
        margin-bottom: 18px;
        box-shadow: 0 0 20px rgba(252, 211, 77, 0.06);
    }}
    .clip-custom-text {{ color: #fcd34d; font-weight: 800; font-size: 15px; margin: 0; letter-spacing: 0.5px;}}

    /* ── VIRAL BADGE IMPROVED ── */
    .viral-badge {{
        margin-top: 16px; padding: 12px 16px;
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.08), rgba(245, 158, 11, 0.03)); 
        border: 1px solid rgba(245, 158, 11, 0.15);
        border-radius: 12px; 
        display: block;
    }}

    /* ── HASHTAG SECTION ── */
    .hashtag-section {{
        background: rgba(15, 15, 17, 0.5);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 12px;
        padding: 14px 18px;
        margin-top: 12px;
    }}
    .hashtag-label {{
        font-size: 11px;
        font-weight: 700;
        color: #71717a;
        text-transform: uppercase;
        letter-spacing: 1.2px;
        margin-bottom: 8px;
    }}
    .hashtag-text {{
        font-size: 14px;
        color: #a78bfa;
        font-weight: 500;
        word-break: break-word;
        line-height: 1.6;
    }}

    /* ── TITLE SELECTOR IMPROVED ── */
    .title-selector-label {{
        font-size: 11px;
        font-weight: 700;
        color: #71717a;
        text-transform: uppercase;
        letter-spacing: 1.5px;
        margin-bottom: 8px;
    }}

    /* ── ANALYZE BUTTON PULSE ── */
    @keyframes analyzePulse {{
        0%, 100% {{ box-shadow: 0 4px 14px 0 rgba(124, 58, 237, 0.39); }}
        50% {{ box-shadow: 0 4px 25px 0 rgba(124, 58, 237, 0.6), 0 0 40px rgba(124, 58, 237, 0.15); }}
    }}

    .wave-container {{ display: flex; align-items: center; gap: 15px; margin: 10px 0; padding: 16px 24px; background: rgba(24, 24, 27, 0.8); backdrop-filter: blur(10px); border-radius: 12px; border: 1px solid rgba(255, 255, 255, 0.05); box-shadow: 0 4px 20px rgba(0,0,0,0.3); }}
    .wave-loader {{ display: flex; align-items: center; gap: 4px; height: 24px; }}
    .wave-bar {{ width: 4px; height: 100%; background: #a855f7; border-radius: 4px; animation: waveAnim 1s ease-in-out infinite; }}
    .wave-bar:nth-child(1) {{ animation-delay: 0.0s; }}
    .wave-bar:nth-child(2) {{ animation-delay: 0.1s; }}
    .wave-bar:nth-child(3) {{ animation-delay: 0.2s; }}
    .wave-bar:nth-child(4) {{ animation-delay: 0.3s; }}
    .wave-bar:nth-child(5) {{ animation-delay: 0.4s; }}
    @keyframes waveAnim {{ 0%, 100% {{ transform: scaleY(0.3); opacity: 0.5;}} 50% {{ transform: scaleY(1); opacity: 1;}} }}
    .wave-text {{ color: #e4e4e7; font-weight: 500; font-size: 15px; letter-spacing: -0.01em;}}
    

    /* ═══════════════════════════════════════════════════════════
       ANÁLISIS V6 — Apple Glassmorphism Design (TyshaClip)
    ═══════════════════════════════════════════════════════════ */

    /* ── Video glass card ── */
    .video-wrap-v6 {{ position:relative; max-width:600px; margin:0 auto 24px; }}
    .video-glow-v6 {{
        position:absolute; top:5%; left:-18%; right:-18%; bottom:-16%;
        background:
            radial-gradient(ellipse at 25% 40%,rgba(220,140,60,.38) 0%,transparent 55%),
            radial-gradient(ellipse at 75% 35%,rgba(80,160,220,.30) 0%,transparent 55%),
            radial-gradient(ellipse at 50% 80%,rgba(168,85,247,.28) 0%,transparent 50%),
            radial-gradient(ellipse at 40% 20%,rgba(240,200,100,.20) 0%,transparent 45%);
        filter:blur(90px); border-radius:40%; z-index:0; pointer-events:none;
    }}
    .video-glass-v6 {{
        position:relative; z-index:1; background:rgba(255,255,255,.055);
        backdrop-filter:blur(30px); -webkit-backdrop-filter:blur(30px);
        border-radius:20px; padding:10px; border:none;
        box-shadow:0 0 0 1px rgba(255,255,255,.06),0 12px 50px rgba(0,0,0,.45),0 2px 16px rgba(0,0,0,.3);
    }}
    .thumb-v6 {{ position:relative; width:100%; aspect-ratio:16/9; border-radius:14px; overflow:hidden; background:#0d0b14; }}
    .thumb-v6 img {{ width:100%; height:100%; object-fit:cover; display:block; }}
    .thumb-v6::after {{ content:''; position:absolute; bottom:0; left:0; right:0; height:55%; background:linear-gradient(transparent,rgba(8,6,15,.92)); pointer-events:none; }}
    .dur-badge-v6 {{ position:absolute; top:10px; right:10px; font-family:'JetBrains Mono',monospace; font-size:10px; font-weight:500; background:rgba(0,0,0,.65); color:#fff; padding:4px 9px; border-radius:6px; letter-spacing:.5px; backdrop-filter:blur(8px); z-index:2; }}
    .vid-overlay-v6 {{ position:absolute; bottom:12px; left:14px; right:14px; z-index:2; display:flex; align-items:flex-end; justify-content:space-between; gap:12px; }}
    .vid-title-v6 {{ font-size:14px; font-weight:700; line-height:1.3; margin-bottom:6px; text-shadow:0 1px 6px rgba(0,0,0,.6); color:rgba(255,255,255,.95); }}
    .ch-row-v6 {{ display:flex; align-items:center; gap:7px; }}
    .ch-avatar-v6 {{ width:20px; height:20px; border-radius:50%; background:linear-gradient(135deg,#a855f7,#7c3aed); display:flex; align-items:center; justify-content:center; font-size:8px; font-weight:700; color:#fff; flex-shrink:0; }}
    .ch-name-v6 {{ font-size:11px; font-weight:400; color:rgba(255,255,255,.55); }}
    .ch-dot-v6 {{ width:3px; height:3px; border-radius:50%; background:rgba(255,255,255,.25); display:inline-block; margin:0 2px; }}
    .vid-views-v6 {{ font-size:11px; color:rgba(255,255,255,.40); font-weight:300; }}
    .lang-tag-v6 {{ flex-shrink:0; font-size:10px; font-weight:500; color:#a855f7; background:rgba(168,85,247,.12); backdrop-filter:blur(10px); border-radius:8px; padding:5px 10px; white-space:nowrap; }}

    /* ── Title area ── */
    .v6-title-area {{ text-align:center; margin-bottom:20px; }}
    .v6-title-area h3 {{ font-size:22px; font-weight:800; margin-bottom:4px; color:rgba(255,255,255,.90); letter-spacing:-.03em; }}
    .v6-title-area p {{ font-size:12px; color:rgba(255,255,255,.38); font-weight:300; letter-spacing:.3px; margin:0; }}

    /* ══ CONFIG BAR PILL — target container after marker ══ */
    /* El marker span está justo antes del st.container, así el siguiente sibling es el wrapper */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] {{
        border-radius: 50px !important;
        background: rgba(255,255,255,0.03) !important;
        border: 1px solid rgba(255,255,255,0.06) !important;
        padding: 4px 16px 4px 4px !important;
        box-shadow: none !important;
    }}
    /* Transparent inner container */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] [data-testid="stContainer"] {{
        background: transparent !important;
        border: none !important;
        backdrop-filter: none !important;
        box-shadow: none !important;
        padding: 0 !important;
    }}
    /* Columns inside pill */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] [data-testid="column"] {{
        background: transparent !important;
        border: none !important;
        box-shadow: none !important;
        padding: 0 4px !important;
        backdrop-filter: none !important;
    }}
    /* Separator before last column (categoría) */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] [data-testid="column"]:last-child {{
        border-left: 1px solid rgba(255,255,255,0.07) !important;
        padding-left: 12px !important;
    }}
    /* Selectbox inside pill */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        div[data-baseweb="select"] > div {{
        background: transparent !important;
        border: 1px solid rgba(255,255,255,0.07) !important;
        border-radius: 18px !important;
    }}
    /* ⚙ CONFIG label */
    .v6-cfg-label {{
        font-size:11px; font-weight:700; letter-spacing:2px; text-transform:uppercase;
        color:rgba(255,255,255,.38); white-space:nowrap;
        padding: 6px 12px 6px 8px;
        border-right: 1px solid rgba(255,255,255,0.07);
        display:inline-block; line-height:1;
    }}
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stMarkdown"] p {{ margin:0 !important; padding:0 !important; }}

    /* ── Language radio chips ── */
    div[data-testid="stRadio"] {{ margin:0 !important; padding:0 !important; }}
    div[data-testid="stRadio"] > label {{ display:none !important; }}
    div[data-testid="stRadio"] > div {{
        display:flex !important; flex-direction:row !important;
        gap:4px !important; background:transparent !important;
        border:none !important; padding:0 !important; flex-wrap:wrap; align-items:center;
    }}
    div[data-testid="stRadio"] > div > label {{
        display:flex !important; align-items:center !important;
        padding:5px 11px !important; border-radius:18px !important;
        font-size:11px !important; font-weight:500 !important;
        border:1px solid rgba(255,255,255,.06) !important;
        background:rgba(255,255,255,0.02) !important; color:rgba(255,255,255,.42) !important;
        cursor:pointer !important; white-space:nowrap !important;
        transition:all .2s !important; margin:0 !important;
    }}
    div[data-testid="stRadio"] > div > label:has(input:checked) {{
        background:rgba(168,85,247,.12) !important;
        border-color:#a855f7 !important; color:#a855f7 !important;
    }}
    div[data-testid="stRadio"] div[data-baseweb="radio"] {{ display:none !important; }}

    /* ── TITLE RADIO: vertical (solo en tarjetas de clips) ── */
    .title-radio-wrap div[data-testid="stRadio"] > div {{
        flex-direction:column !important;
        gap:6px !important; flex-wrap:wrap !important; align-items:stretch !important;
    }}
    .title-radio-wrap div[data-testid="stRadio"] > div > label {{
        border-radius:12px !important;
        padding:8px 14px !important;
        font-size:12px !important;
        white-space:normal !important;
        line-height:1.4 !important;
    }}

    /* ══ PANELES — bordes finos + fondo correcto + altura igual ══ */
    /* Override con máxima especificidad — neutraliza global glassmorphism */
    .stApp div[data-testid="stVerticalBlockBorderWrapper"] {{
        border: 1px solid rgba(255,255,255,0.06) !important;
        border-radius: 16px !important;
        background: rgba(255,255,255,0.03) !important;
        box-shadow: none !important;
    }}
    /* Config pill usa border-radius:50px — no sobreescribir */
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"],
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] > div,
    .stApp [data-testid="element-container"]:has(#v6-cfg-marker) + [data-testid="element-container"]
        [data-testid="stVerticalBlockBorderWrapper"] > div > div {{
        border-radius: 50px !important;
    }}
    /* Igual altura entre paneles */
    .stApp div[data-testid="stHorizontalBlock"]:has(#v6_search_inp) {{
        align-items: stretch !important;
    }}
    .stApp div[data-testid="stHorizontalBlock"]:has(#v6_search_inp)
        > div[data-testid="column"] {{
        display: flex !important; flex-direction: column !important;
    }}
    .stApp div[data-testid="stHorizontalBlock"]:has(#v6_search_inp)
        > div[data-testid="column"]
        > div[data-testid="stVerticalBlockBorderWrapper"] {{
        flex: 1 !important;
    }}

    /* ── Panel labels y hints ── */
    .panel-label-v6 {{ font-size:10px; font-weight:600; letter-spacing:2px; text-transform:uppercase; color:rgba(255,255,255,.38); margin-bottom:10px; display:flex; align-items:center; gap:7px; }}
    .panel-dot-v6 {{ width:5px; height:5px; border-radius:50%; background:#a855f7; flex-shrink:0; }}
    .panel-tag-v6 {{ margin-left:auto; font-size:9px; font-weight:400; color:rgba(255,255,255,.20); background:rgba(255,255,255,.04); border:1px solid rgba(255,255,255,.07); border-radius:4px; padding:2px 6px; text-transform:none; letter-spacing:0; }}
    .search-hint-v6 {{ margin-top:7px; font-size:11px; color:rgba(255,255,255,.18); font-weight:300; line-height:1.5; }}
    .search-hint-v6 b {{ color:rgba(255,255,255,.40); font-weight:500; }}

    /* ── Search input estilo HTML ── */
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        div[data-baseweb="input"] {{
        background: rgba(255,255,255,0.03) !important;
        border: 1px solid rgba(255,255,255,0.06) !important;
        border-radius: 8px !important;
        height: auto !important; min-height: unset !important;
        box-shadow: none !important;
    }}
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        div[data-baseweb="input"]:focus-within,
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        div[data-baseweb="input"]:focus-within > div,
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        div[data-baseweb="input"]:focus-within > div > div {{
        border-color: rgba(255,255,255,0.55) !important;
        box-shadow: 0 0 0 1px rgba(255,255,255,0.18) !important;
        outline: none !important;
    }}
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        input:focus,
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        input:focus-visible {{
        box-shadow: none !important;
        outline: none !important;
        border-color: rgba(255,255,255,0.55) !important;
    }}
    .stApp div[data-testid="stVerticalBlockBorderWrapper"]:has(#v6_search_inp)
        input[type="text"] {{
        background-image: none !important;
        padding: 7px 11px !important;
        font-size: 12px !important; font-weight: 300 !important;
        color: rgba(255,255,255,0.90) !important;
    }}

    /* ── Time row pills ── */
    .time-row-v6 {{ display:flex; align-items:center; gap:10px; margin-bottom:6px; }}
    .time-pill-v6 {{ font-family:'JetBrains Mono',monospace; font-size:12px; font-weight:500; color:#a855f7; background:rgba(168,85,247,.10); border-radius:7px; padding:4px 10px; letter-spacing:.5px; }}
    .time-arrow-v6 {{ color:rgba(255,255,255,.15); font-size:15px; }}

    /* ── Slider nativo estilizado como HTML timeline ── */
    /* Track background */
    .stApp [data-testid="stVerticalBlockBorderWrapper"]:has(#v6_rango_slider)
        [data-baseweb="slider"] [data-testid="stSliderTrack"] {{
        height: 4px !important;
        background: rgba(255,255,255,0.05) !important;
        border-radius: 2px !important;
    }}
    /* Track fill (active portion) */
    .stApp [data-testid="stVerticalBlockBorderWrapper"]:has(#v6_rango_slider)
        [data-baseweb="slider"] [data-testid="stSliderTrack"] > div:first-child {{
        background: linear-gradient(90deg,#a855f7,#c084fc) !important;
        border-radius: 2px !important;
    }}
    /* Thumbs */
    .stApp [data-testid="stVerticalBlockBorderWrapper"]:has(#v6_rango_slider)
        [data-baseweb="slider"] [role="slider"] {{
        width: 14px !important; height: 14px !important;
        background: #a855f7 !important;
        border: 3px solid #09090b !important;
        box-shadow: 0 0 0 2px #a855f7, 0 2px 6px rgba(0,0,0,.5) !important;
        border-radius: 50% !important;
    }}
    /* Thumb labels (valores encima) */
    .stApp [data-testid="stVerticalBlockBorderWrapper"]:has(#v6_rango_slider)
        [data-testid="stThumbValue"] {{
        color: #a855f7 !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 10px !important;
        background: rgba(168,85,247,0.10) !important;
        border-radius: 5px !important;
        padding: 2px 6px !important;
    }}

    /* ── Timeline labels debajo del slider ── */
    .tl-v6-labels {{ display:flex; justify-content:space-between; font-family:'JetBrains Mono',monospace; font-size:9px; color:rgba(255,255,255,.18); padding:0 2px; }}

    /* ── Hide components.html zero-height iframes ── */
    iframe[height="0"], iframe[height="1"],
    [data-testid="stCustomComponentV1"] iframe {{
        display: none !important;
        height: 0 !important;
        min-height: 0 !important;
    }}
    [data-testid="stCustomComponentV1"] {{
        height: 0 !important;
        min-height: 0 !important;
        overflow: hidden !important;
        margin: 0 !important;
        padding: 0 !important;
    }}

    /* ── Skip hint ── */
    .skip-hint-v6 {{ font-size:10px; color:rgba(255,255,255,.15); font-style:italic; margin-left:8px; }}

    /* ── CTA button analizar — primaryColor del tema = #1e1e2e, ya es gris ── */
    button[data-testid="baseButton-primary"] {{
        border-radius: 10px !important;
        padding: 14px 20px !important;
        font-size: 12px !important;
        font-weight: 700 !important;
        letter-spacing: 1.5px !important;
        text-transform: uppercase !important;
        border: 1px solid rgba(255,255,255,0.15) !important;
        box-shadow: none !important;
    }}
    button[data-testid="baseButton-primary"]:hover {{
        background: #2a2a3e !important;
        box-shadow: none !important;
        transform: none !important;
    }}

    /* ── Pistas warning ── */
    .pistas-warning-v6 {{
        background:linear-gradient(135deg,rgba(251,191,36,0.10),rgba(251,146,60,0.06));
        border:1px solid rgba(251,191,36,0.30); border-radius:10px;
        padding:12px 16px; margin-bottom:14px;
        display:flex; align-items:center; gap:10px;
        color:#fbbf24; font-size:13px; font-weight:600;
    }}
</style>
""", unsafe_allow_html=True)


def render_hero_carousel():
    """
    Hero animado TyshaClip Studio — versión final.

    IMÁGENES LOCALES:
    Crea la carpeta  assets/carousel/  junto a Clip.py y pon ahí:
      slide1.jpg … slide6.jpg  (420x250 px aprox) — para el rectángulo grande
      mini1.jpg  … mini6.jpg   (185x122 px aprox) — para el carrusel inferior
    Si los archivos no existen se usan gradientes de color como fallback.

    PARA CONSEGUIR IMÁGENES SIN PROBLEMAS DE DERECHOS:
    - pexels.com   → busca "podcast studio", "content creator", "gaming streamer"
      Descarga gratis, sin registro, uso comercial permitido (licencia Pexels).
    - pixabay.com  → igual, completamente libre.
    - unsplash.com → también libre con Unsplash License.
    Descarga la imagen, renómbrala slide1.jpg etc. y ponla en assets/carousel/.
    """
    import streamlit.components.v1 as components
    import base64, os

    def img64(path):
        try:
            with open(path, "rb") as f:
                ext = path.rsplit(".", 1)[-1].lower()
                mime = "jpeg" if ext in ("jpg", "jpeg") else ext
                return f"url('data:image/{mime};base64,{base64.b64encode(f.read()).decode()}') center/cover no-repeat"
        except:
            return None

    assets = "assets/carousel"
    FALLBACKS = [
        "linear-gradient(160deg,#1e1b4b,#312e81,#1e3a5f)",
        "linear-gradient(160deg,#1f2937,#111827,#0f172a)",
        "linear-gradient(160deg,#0c4a6e,#075985,#0369a1)",
        "linear-gradient(160deg,#3b0764,#4c1d95,#5b21b6)",
        "linear-gradient(160deg,#1c1917,#292524,#1c1917)",
        "linear-gradient(160deg,#0f172a,#1e293b,#0f172a)",
    ]

    slide_bgs, mini_bgs = [], []
    for i in range(1, 7):
        sb = mb = None
        for ext in ("jpg", "jpeg", "png", "webp"):
            if not sb:
                p = os.path.join(assets, f"slide{i}.{ext}")
                if os.path.exists(p): sb = img64(p)
            if not mb:
                p = os.path.join(assets, f"mini{i}.{ext}")
                if os.path.exists(p): mb = img64(p)
        slide_bgs.append(sb or FALLBACKS[i - 1])
        mini_bgs.append(mb or FALLBACKS[i - 1])

    DATA = [
        ("Impact Theory",     "Podcast",    "2:01:44", 98, 0),
        ("Young & Profiting", "Entrevista",  "49:50",  97, 1),
        ("Beach Drone",       "Shorts",      "20:54",  95, 2),
        ("Gaming VOD",        "Gaming",     "1:23:11", 99, 3),
        ("Podcast Clip",      "Viral",       "31:00",  94, 4),
        ("Talk Show",         "Reels",      "1:12:05", 96, 5),
    ]

    # Escapar comillas simples en los bg strings para JS seguro
    def esc(s): return s.replace("'", "\\'")

    clips_js = ",".join([
        f'{{lbl:"{lbl}",cat:"{cat}",t:"{t}",s:{s},p:{p},bg:"{esc(slide_bgs[idx])}",mbg:"{esc(mini_bgs[idx])}"}}'
        for idx, (lbl, cat, t, s, p) in enumerate(DATA)
    ])

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  html,body {{ background:transparent; overflow:hidden;
    font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif; }}

  .hw {{ display:flex; flex-direction:column; align-items:center; gap:20px; padding:10px 0 16px; }}

  /* ── Stage rectángulo grande ── */
  .hs {{
    position:relative; width:420px; max-width:94vw; height:250px;
    border-radius:18px; overflow:hidden; background:#18181b;
    border:1px solid rgba(124,58,237,0.3);
    box-shadow:0 0 0 1px rgba(255,255,255,0.04),
               0 20px 50px rgba(124,58,237,0.18), 0 8px 24px rgba(0,0,0,0.7);
  }}

  /* ── Cada card del hero ── */
  .hc {{
    position:absolute; inset:0; border-radius:17px; overflow:hidden;
    transform:translateY(105%) scale(0.97); opacity:0;
    transition:transform .56s cubic-bezier(.34,1.15,.64,1), opacity .38s ease;
  }}
  .hc.on  {{ transform:translateY(0) scale(1); opacity:1; }}
  .hc.out {{ transform:translateY(-105%) scale(0.97); opacity:0;
             transition:transform .43s cubic-bezier(.4,0,1,1), opacity .3s ease; }}

  .cbg  {{ position:absolute; inset:0; background-size:cover; background-position:center; }}
  .cdim {{ position:absolute; inset:0; background:rgba(9,9,11,.25); }}
  .cfad {{ position:absolute; bottom:0; left:0; right:0; height:65%;
           background:linear-gradient(to top,rgba(9,9,11,.97),transparent); }}
  .cshi {{ position:absolute; top:0; left:0; right:0; height:1px;
           background:linear-gradient(90deg,transparent,rgba(167,139,250,.5),transparent); }}

  .cplay {{
    position:absolute; top:44%; left:50%; transform:translate(-50%,-50%);
    width:52px; height:52px; border-radius:50%;
    background:rgba(124,58,237,.3); backdrop-filter:blur(14px);
    border:1px solid rgba(167,139,250,.5);
    display:flex; align-items:center; justify-content:center;
    box-shadow:0 0 28px rgba(124,58,237,.6); cursor:pointer;
  }}
  .cplay svg {{ margin-left:3px; }}
  .cdur {{
    position:absolute; top:13px; left:13px;
    background:rgba(0,0,0,.65); border-radius:6px; padding:3px 9px;
    font-size:11px; color:rgba(255,255,255,.8); font-family:monospace;
  }}
  .cplat {{ position:absolute; top:11px; right:11px; }}
  .cbot  {{
    position:absolute; bottom:15px; left:18px; right:18px;
    display:flex; justify-content:space-between; align-items:flex-end;
  }}
  .ccat  {{ font-size:9px; color:#a78bfa; letter-spacing:2px;
            text-transform:uppercase; margin-bottom:3px; }}
  .clbl  {{ font-size:17px; font-weight:700; color:#fff;
            letter-spacing:-.02em; text-shadow:0 1px 8px rgba(0,0,0,.9); }}
  .cswrap {{ text-align:right; }}
  .csl   {{ font-size:8px; color:#52525b; letter-spacing:1.5px; text-transform:uppercase; }}
  .csn   {{ font-size:32px; font-weight:900; color:#facc15; line-height:1;
            font-family:Georgia,serif; text-shadow:0 1px 12px rgba(0,0,0,.9); }}

  /* ── Dots ── */
  .dots {{ display:flex; gap:7px; align-items:center; }}
  .dot  {{ height:6px; border-radius:3px; border:none; cursor:pointer;
           background:rgba(255,255,255,.15); padding:0;
           transition:width .3s,background .3s,box-shadow .3s; }}
  .dot.on {{ background:#7c3aed; box-shadow:0 0 10px #7c3aed; }}

  /* ── Carrusel inferior — solo cards, sin fila de iconos separada ── */
  .cw {{ position:relative; width:100%; overflow:hidden; }}
  .fl {{ position:absolute; top:0; bottom:0; left:0;  width:100px; z-index:10;
         background:linear-gradient(to right,#09090b,transparent); pointer-events:none; }}
  .fr {{ position:absolute; top:0; bottom:0; right:0; width:100px; z-index:10;
         background:linear-gradient(to left,#09090b,transparent);  pointer-events:none; }}

  @keyframes sc {{ from{{transform:translateX(0)}} to{{transform:translateX(var(--s))}} }}
  .ct {{
    display:flex; gap:12px; will-change:transform;
    animation:sc linear infinite;
  }}
  .ct:hover {{ animation-play-state:paused; }}

  /* ── Icono plataforma (reutilizado en hero y mini) ── */
  .pi {{
    border-radius:50%; display:flex; align-items:center; justify-content:center;
    border:2px solid rgba(255,255,255,.14); box-shadow:0 2px 10px rgba(0,0,0,.6);
    flex-shrink:0;
  }}

  /* ── Mini card ── */
  .mc {{
    position:relative; width:185px; height:122px;
    border-radius:12px; overflow:hidden; flex-shrink:0;
    border:1px solid rgba(255,255,255,.07); cursor:pointer;
    transition:transform .2s,box-shadow .2s,border-color .2s;
  }}
  .mc:hover {{
    transform:scale(1.05) translateY(-4px);
    box-shadow:0 14px 32px rgba(124,58,237,.35);
    border-color:rgba(124,58,237,.45);
  }}
  .mbg  {{ position:absolute; inset:0; background-size:cover; background-position:center; }}
  .mov  {{ position:absolute; inset:0; background:rgba(9,9,11,.2); }}
  .mfad {{ position:absolute; bottom:0; left:0; right:0; height:55%;
           background:linear-gradient(to top,rgba(9,9,11,.92),transparent); }}
  .mdur {{ position:absolute; top:7px; left:7px; background:rgba(0,0,0,.65);
           border-radius:4px; padding:2px 6px; font-size:9px;
           color:rgba(255,255,255,.75); font-family:monospace; }}
  .mplat{{ position:absolute; top:6px; right:6px; }}
  .msl  {{ font-size:7.5px; color:#52525b; letter-spacing:1px;
           text-transform:uppercase; line-height:1.3; }}
  .msn  {{ font-size:20px; font-weight:900; color:#facc15; line-height:1;
           font-family:Georgia,serif; text-shadow:0 1px 6px rgba(0,0,0,.9); }}
  .msw  {{ position:absolute; bottom:7px; left:9px; }}
</style>
</head>
<body>
<div class="hw">

  <!-- Glow + stage + dots -->
  <div style="position:relative;display:flex;flex-direction:column;align-items:center;gap:16px;">
    <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
      width:440px;height:290px;border-radius:50%;pointer-events:none;
      background:radial-gradient(ellipse,rgba(124,58,237,.13) 0%,transparent 68%);"></div>
    <div class="hs" id="stage"></div>
    <div class="dots" id="dots"></div>
  </div>

  <!-- Carrusel inferior — solo cards (los iconos van DENTRO de cada card) -->
  <div class="cw">
    <div class="fl"></div>
    <div class="fr"></div>
    <div style="overflow:hidden;">
      <div class="ct" id="ct"></div>
    </div>
  </div>

</div>
<script>
const CLIPS = [{clips_js}];
const PL = [
  {{ bg:"#FF0000",    ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.5 12 3.5 12 3.5s-7.5 0-9.4.5A3 3 0 0 0 .5 6.2 31 31 0 0 0 0 12a31 31 0 0 0 .5 5.8 3 3 0 0 0 2.1 2.1c1.9.5 9.4.5 9.4.5s7.5 0 9.4-.5a3 3 0 0 0 2.1-2.1A31 31 0 0 0 24 12a31 31 0 0 0-.5-5.8zM9.7 15.5V8.5l6.3 3.5-6.3 3.5z"/></svg>' }},
  {{ bg:"linear-gradient(45deg,#f09433,#e6683c,#dc2743,#cc2366,#bc1888)", ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M12 2.2c3.2 0 3.6 0 4.9.1 3.3.2 4.8 1.7 5 5 .1 1.3.1 1.6.1 4.8 0 3.2 0 3.6-.1 4.8-.2 3.3-1.7 4.8-5 5-1.3.1-1.6.1-4.9.1-3.2 0-3.6 0-4.8-.1-3.3-.2-4.8-1.7-5-5C2.1 15.6 2 15.3 2 12c0-3.2 0-3.6.1-4.8.2-3.3 1.7-4.8 5-5 1.2-.1 1.6-.1 4.9-.1zm0 4a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 12 6.2zm0 9.6a3.8 3.8 0 1 1 0-7.6 3.8 3.8 0 0 1 0 7.6zm6.4-10a1.4 1.4 0 1 0 0 2.8 1.4 1.4 0 0 0 0-2.8z"/></svg>' }},
  {{ bg:"#0A66C2",    ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M20.4 20.4h-3.6v-5.6c0-1.3 0-3-1.8-3s-2.1 1.4-2.1 2.9v5.7H9.4V9h3.4v1.6h.1c.5-.9 1.6-1.8 3.4-1.8 3.6 0 4.3 2.4 4.3 5.5v6.1zM5.3 7.4a2.1 2.1 0 1 1 0-4.2 2.1 2.1 0 0 1 0 4.2zm1.8 13H3.5V9h3.6v11.4zM22.2 0H1.8C.8 0 0 .8 0 1.7v20.6C0 23.2.8 24 1.8 24h20.4c1 0 1.8-.8 1.8-1.7V1.7C24 .8 23.2 0 22.2 0z"/></svg>' }},
  {{ bg:"#010101",    ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M19.6 3.3A4.8 4.8 0 0 1 14.9 0h-3.7v16.4a2.9 2.9 0 0 1-5.8 0 2.9 2.9 0 0 1 2.9-2.9c.3 0 .5 0 .8.1V9.5c-.3 0-.5-.1-.8-.1A6.6 6.6 0 0 0 1.7 16a6.6 6.6 0 0 0 13.2 0V8a8.5 8.5 0 0 0 5 1.6V6a4.9 4.9 0 0 1-2.3-.7z"/></svg>' }},
  {{ bg:"#1877F2",    ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M24 12.1C24 5.4 18.6 0 12 0S0 5.4 0 12.1C0 18.1 4.4 23.1 10.1 24v-8.4H7.1v-3.5h3V9.4c0-3 1.8-4.7 4.5-4.7 1.3 0 2.7.2 2.7.2v3h-1.5c-1.5 0-2 .9-2 1.9v2.3h3.4l-.5 3.5h-2.8V24C19.6 23.1 24 18.1 24 12.1z"/></svg>' }},
  {{ bg:"#000000",    ic:'<svg viewBox="0 0 24 24" fill="white" width="13" height="13"><path d="M18.9 1h3.7l-8 9.2L24 23h-7.4l-5.8-7.5L4.3 23H.6l8.6-9.8L0 1h7.6l5.2 6.8L18.9 1zm-1.3 19.8h2L6.5 3.2H4.4l13.2 17.6z"/></svg>' }},
];

function pi(p,sz) {{
  return `<div class="pi" style="width:${{sz}}px;height:${{sz}}px;background:${{p.bg}};">${{p.ic}}</div>`;
}}

// ── Hero cards (primera nace visible) ─────────────────────────────
function heroHTML(c, first) {{
  return `<div class="hc${{first?' on':''}}">
    <div class="cbg" style="background:${{c.bg}};"></div>
    <div class="cdim"></div><div class="cfad"></div><div class="cshi"></div>
    <div class="cplay"><svg width="18" height="18" viewBox="0 0 24 24" fill="white"><path d="M8 5v14l11-7z"/></svg></div>
    <div class="cdur">${{c.t}}</div>
    <div class="cplat">${{pi(PL[c.p],32)}}</div>
    <div class="cbot">
      <div><div class="ccat">${{c.cat}}</div><div class="clbl">${{c.lbl}}</div></div>
      <div class="cswrap"><div class="csl">SCORE</div><div class="csn">${{c.s}}</div></div>
    </div>
  </div>`;
}}

// ── Mini cards (iconos DENTRO, no fila separada) ───────────────────
function miniHTML(c) {{
  return `<div class="mc">
    <div class="mbg" style="background:${{c.mbg}};"></div>
    <div class="mov"></div><div class="mfad"></div>
    <div class="mdur">${{c.t}}</div>
    <div class="mplat">${{pi(PL[c.p],24)}}</div>
    <div class="msw"><div class="msl">SCORE</div><div class="msn">${{c.s}}</div></div>
  </div>`;
}}

// ── Construir stage ────────────────────────────────────────────────
const stage = document.getElementById('stage');
CLIPS.forEach((c,i) => stage.insertAdjacentHTML('beforeend', heroHTML(c, i===0)));
const cards = Array.from(stage.querySelectorAll('.hc'));

// ── Dots ───────────────────────────────────────────────────────────
const dotsEl = document.getElementById('dots');
CLIPS.forEach((_,i) => {{
  const b = document.createElement('button');
  b.className = 'dot' + (i===0?' on':'');
  b.style.width = i===0 ? '24px' : '6px';
  b.onclick = () => goTo(i);
  dotsEl.appendChild(b);
}});

// ── Carrusel triple (solo mini cards) ─────────────────────────────
const TRIPLE = [...CLIPS,...CLIPS,...CLIPS];
const CW=185, CG=12, STEP=CW+CG;
const shift = -(STEP * CLIPS.length);
const ct = document.getElementById('ct');
ct.style.setProperty('--s', shift+'px');
ct.style.animationDuration = CLIPS.length * 2.8 + 's';
TRIPLE.forEach(c => ct.insertAdjacentHTML('beforeend', miniHTML(c)));

// ── Lógica transición vertical ────────────────────────────────────
let cur=0, busy=false;
function updDots(i) {{
  [...dotsEl.children].forEach((d,j) => {{
    d.classList.toggle('on', j===i);
    d.style.width = j===i ? '24px' : '6px';
  }});
}}
function goTo(n) {{
  if(busy || n===cur) return; busy=true;
  const ce=cards[cur], ne=cards[n];
  ne.style.transition='none';
  ne.classList.remove('on','out');
  ne.style.transform='translateY(105%) scale(0.97)';
  ne.style.opacity='0';
  ne.offsetHeight;
  ce.classList.remove('on'); ce.classList.add('out');
  ne.style.transition=''; ne.classList.add('on');
  updDots(n); cur=n;
  setTimeout(()=>{{ ce.classList.remove('out'); ce.style.transform=''; ce.style.opacity=''; busy=false; }}, 660);
}}
// Primera card ya nace visible (.on en HTML), solo arrancamos autoplay
setTimeout(() => {{ setInterval(()=>goTo((cur+1)%CLIPS.length), 3400); }}, 300);
</script>
</body>
</html>"""
    components.html(html, height=530, scrolling=False)

# INYECTAMOS EL TÍTULO FIJO CON UN DIV PARA EVITAR EL ICONO DE COPIAR DE STREAMLIT
st.markdown('<div class="fixed-title">TyshaClip</div>', unsafe_allow_html=True)

# Borde giratorio del botón analizar — via JS (CSS puro no puede atravesar el DOM de Streamlit)
components.html("""
<script>
(function() {
  function applyBorder() {
    var doc = window.parent.document;
    var wrap = doc.querySelector('.btn-analizar-wrap');
    if (!wrap) { setTimeout(applyBorder, 500); return; }

    // Inyectar estilos del canvas giratorio
    if (!doc.getElementById('rotate-border-style')) {
      var s = doc.createElement('style');
      s.id = 'rotate-border-style';
      s.textContent = `
        .btn-analizar-wrap {
          position: relative !important;
          overflow: hidden !important;
          border-radius: 16px !important;
          padding: 2px !important;
          background: transparent !important;
        }
        .rb-spinner {
          position: absolute;
          top: 50%; left: 50%;
          width: 300%; height: 300%;
          transform: translate(-50%, -50%) rotate(0deg);
          background: conic-gradient(
            transparent 0deg,
            rgba(255,255,255,0.08) 30deg,
            rgba(255,255,255,0.22) 80deg,
            rgba(255,255,255,0.08) 130deg,
            transparent 160deg,
            transparent 360deg
          );
          animation: rbSpin 3.5s linear infinite;
          pointer-events: none;
          z-index: 0;
        }
        .rb-cover {
          position: absolute;
          inset: 2px;
          border-radius: 14px;
          background: #09090b;
          pointer-events: none;
          z-index: 1;
        }
        .btn-analizar-wrap .stButton {
          position: relative !important;
          z-index: 2 !important;
        }
        @keyframes rbSpin {
          from { transform: translate(-50%, -50%) rotate(0deg); }
          to   { transform: translate(-50%, -50%) rotate(360deg); }
        }
      `;
      doc.head.appendChild(s);
    }

    // Insertar los divs giratorios si no existen
    if (!wrap.querySelector('.rb-spinner')) {
      var spinner = doc.createElement('div');
      spinner.className = 'rb-spinner';
      var cover = doc.createElement('div');
      cover.className = 'rb-cover';
      wrap.insertBefore(spinner, wrap.firstChild);
      wrap.insertBefore(cover, wrap.firstChild);
    }
  }
  setTimeout(applyBorder, 800);
})();
</script>
""", height=0)


carpeta_actual = os.path.dirname(os.path.abspath(__file__))
carpeta_cache = os.path.join(carpeta_actual, "cache_videos")
if not os.path.exists(carpeta_cache): os.makedirs(carpeta_cache)
carpeta_salida = os.path.join(carpeta_actual, "outputs")
os.makedirs(carpeta_salida, exist_ok=True)

ffmpeg_local = os.path.join(carpeta_actual, "ffmpeg.exe")
if os.path.exists(ffmpeg_local):
    ffmpeg_exe = ffmpeg_local
else:
    ffmpeg_system = shutil.which("ffmpeg")
    if ffmpeg_system:
        ffmpeg_exe = ffmpeg_system
    else:
        st.error(t('missing_tools'))
        st.stop()

def limpiar_cache():
    if 'last_clean' in st.session_state and (time.time() - st.session_state['last_clean'] < 600):
        return
    ahora = time.time()
    # Solo limpiar archivos TEMPORALES del cache — nunca tocar carpeta_actual
    # carpeta_actual puede tener assets permanentes (outro, marca de agua, logos)
    _temp_prefixes = ("temp_", "pre_cut_", "cut_", "analisis_", "audio_only_", "preview_src_", "preview_clip_")
    rutas = [os.path.join(carpeta_cache, "*")]
    # Solo borrar archivos temporales de carpeta_actual (por nombre)
    for ext in ["*.mp4", "*.wav", "*.srt", "*.ass"]:
        for f in glob.glob(os.path.join(carpeta_actual, ext)):
            _bn = os.path.basename(f)
            # Solo borrar si es un archivo temporal generado por la app
            if not _bn.startswith(_temp_prefixes): continue
            try:
                if 'url_actual' in st.session_state and st.session_state.url_actual and os.path.abspath(f) == os.path.abspath(st.session_state.url_actual): continue
                if os.path.getmtime(f) < ahora - 1200: os.remove(f)
            except: pass
    # Limpiar cache_videos (todo es temporal ahí, excepto outro cacheados)
    for f in glob.glob(os.path.join(carpeta_cache, "*")):
        try:
            _bn = os.path.basename(f)
            if _bn.startswith("outro"): continue  # outro cacheados
            if 'url_actual' in st.session_state and st.session_state.url_actual and os.path.abspath(f) == os.path.abspath(st.session_state.url_actual): continue
            if os.path.getmtime(f) < ahora - 1200: os.remove(f)
        except: pass
    st.session_state['last_clean'] = ahora

limpiar_cache()

# --- 2. CONFIGURACIÓN ---
import uuid
if 'session_id' not in st.session_state:
    st.session_state.session_id = uuid.uuid4().hex[:10]  # ID único por usuario/sesión

SID = st.session_state.session_id  # Prefijo para todos los archivos temporales

# Límites de seguridad para producción
MAX_DURACION_VIDEO_MIN = 120   # máximo 2 horas de video a analizar
MAX_DURACION_CLIP_SEG  = 60    # también cubre candidatos automáticos de 45–60s

if 'clips_detectados' not in st.session_state: st.session_state.clips_detectados = []
if 'energy_data' not in st.session_state: st.session_state.energy_data = [] 
if 'url_actual' not in st.session_state: st.session_state.url_actual = ""
if 'duracion_total' not in st.session_state: st.session_state.duracion_total = 0
if 'videos_procesados' not in st.session_state: st.session_state.videos_procesados = {}
if 'current_thumbnail' not in st.session_state: st.session_state.current_thumbnail = None 
if 'current_title' not in st.session_state: st.session_state.current_title = None 
if 'categoria_actual' not in st.session_state: st.session_state.categoria_actual = None 
if 'show_manual' not in st.session_state: st.session_state.show_manual = False 
# Completed clips persist under outputs/; only temporary files use cache_videos/.
def _es_resultado_local(path):
    """Only expose generated videos inside outputs, including resolved symlinks."""
    from pathlib import Path
    try:
        resolved = Path(path).resolve()
        return (resolved.is_relative_to(Path(carpeta_salida).resolve())
                and resolved.suffix.lower() == ".mp4" and resolved.is_file())
    except (OSError, ValueError, TypeError):
        return False

def _cargar_videos_locales():
    metadata_path = os.path.join(carpeta_salida, "history.json")
    try:
        with open(metadata_path, encoding="utf-8") as handle:
            entries = json.load(handle)
        if not isinstance(entries, list):
            return []
        return [entry for entry in entries if isinstance(entry, dict)
                and isinstance(entry.get("nombre"), str)
                and _es_resultado_local(entry.get("ruta", ""))][:50]
    except (OSError, ValueError, TypeError):
        return []

if 'videos_creados' not in st.session_state:
    st.session_state.videos_creados = _cargar_videos_locales()

def _registrar_video_creado(ruta_salida: str, nombre: str, dur_seg: int, formato: str):
    """Keep generated clips and their metadata on this computer."""
    if not os.path.isfile(ruta_salida) or os.path.getsize(ruta_salida) == 0:
        raise RuntimeError("No se creó un archivo de video válido.")
    entry = {
        "nombre": os.path.basename(nombre), "ruta": os.path.abspath(ruta_salida),
        "dur": f"{dur_seg}s", "fmt": str(formato),
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    entries = [v for v in st.session_state.get("videos_creados", []) if v.get("ruta") != entry["ruta"]]
    st.session_state.videos_creados = [entry, *entries][:50]
    metadata_path = os.path.join(carpeta_salida, "history.json")
    with open(metadata_path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(st.session_state.videos_creados, handle, ensure_ascii=False, indent=2)
    os.replace(metadata_path + ".tmp", metadata_path)

def render_panel_videos():
    """Download previously completed clips from their persistent local folder."""
    videos = st.session_state.get("videos_creados", [])
    if not videos:
        return
    with st.expander(t("my_videos"), expanded=False):
        st.caption("outputs/ — saved on this computer" if st.session_state.language == "en" else "outputs/ — archivos guardados en este equipo")
        for index, video in enumerate(videos):
            path = video.get("ruta", "")
            if not _es_resultado_local(path):
                continue
            with open(path, "rb") as handle:
                st.download_button(video["nombre"], handle, file_name=video["nombre"],
                                   mime="video/mp4", key=f"local_history_{index}")


def transcribir_audio_local(audio_path: str, language: str = "auto", word_timestamps: bool = False, task: str = "transcribe") -> list:
    """Run faster-whisper locally; errors reach the UI instead of faking success."""
    segments = transcribe_audio(audio_path, language=language, word_timestamps=word_timestamps, task=task)
    if not segments or not any(segment.text.strip() for segment in segments):
        raise RuntimeError("Whisper no detectó voz en el audio. Revisa el archivo o el idioma seleccionado.")
    return segments

# --- 3. FUNCIONES ---

def obtener_duracion(url):
    if os.path.exists(url):
        try:
            cap = cv2.VideoCapture(url)
            fps = cap.get(cv2.CAP_PROP_FPS)
            frames = cap.get(cv2.CAP_PROP_FRAME_COUNT)
            cap.release()
            if fps > 0: return int(frames / fps)
        except: return 600
    else:
        _es_yt_dur = "youtube.com" in url or "youtu.be" in url
        _cookie_dur = _cookie_options() if _es_yt_dur else {}
        for _dur_opts in [
            {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **YTDLP_JS, **_YTDLP_PO_TOKEN_OPTS, **_cookie_dur},
            {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **_cookie_dur},
        ]:
            try:
                with yt_dlp.YoutubeDL(_dur_opts) as ydl:
                    info = ydl.extract_info(url, download=False)
                    if info:
                        dur = info.get('duration')
                        if dur: return int(dur)
            except: pass
    return 600

def crear_mascara_redondeada(w, h, r, ruta_salida):
    mask = np.zeros((h, w, 4), dtype=np.uint8)
    color = (255, 255, 255, 255)
    cv2.rectangle(mask, (r, 0), (w - r, h), color, -1)
    cv2.rectangle(mask, (0, r), (w, h - r), color, -1)
    cv2.circle(mask, (r, r), r, color, -1, cv2.LINE_AA)
    cv2.circle(mask, (w - r, r), r, color, -1, cv2.LINE_AA)
    cv2.circle(mask, (r, h - r), r, color, -1, cv2.LINE_AA)
    cv2.circle(mask, (w - r, h - r), r, color, -1, cv2.LINE_AA)
    cv2.imwrite(ruta_salida, mask)
    return ruta_salida

def obtener_id_video(url):
    if os.path.exists(url): return os.path.basename(url)
    # Patrones soportados:
    #   youtube.com/watch?v=VIDEO_ID                         → v=
    #   youtu.be/VIDEO_ID                                    → /
    #   youtu.be/VIDEO_ID?si=TOKEN                           → /  (¡con ?si= a remover!)
    #   youtube.com/shorts/VIDEO_ID                          → /shorts/
    #   youtube.com/embed/VIDEO_ID                           → /embed/
    #   youtube.com/live/VIDEO_ID                            → /live/
    # Regex de IDs YouTube: 11 caracteres exactos [A-Za-z0-9_-]
    m = re.search(
        r"(?:youtube\.com/(?:watch\?v=|shorts/|embed/|live/|v/)|youtu\.be/)([A-Za-z0-9_-]{11})",
        url
    )
    if m:
        return m.group(1)
    # Fallback legacy (por si llega un formato raro): cortar hasta el primer separador
    if "v=" in url:
        return url.split("v=")[1].split("&")[0].split("?")[0].split("#")[0][:11]
    if "youtu.be" in url:
        return url.split("youtu.be/")[1].split("?")[0].split("&")[0].split("#")[0].split("/")[0][:11]
    return f"video_{int(time.time())}"

def verificar_cache(id_video, sufijo=""):
    patron = os.path.join(carpeta_cache, f"{id_video}{sufijo}.*")
    archivos = glob.glob(patron)
    if archivos: return archivos[0]
    return None

def img_to_html(ruta_imagen):
    try:
        with open(ruta_imagen, "rb") as f: data = f.read(); encoded = base64.b64encode(data).decode()
        return f'<div style="display: flex; justify-content: center; align-items: center; width: 100%;"><img src="data:image/png;base64,{encoded}" style="max-height: 400px; width: auto; border-radius: 16px; box-shadow: 0 10px 25px rgba(0,0,0,0.5);"></div>'
    except: return None

def _barra_procesando(placeholder, texto="Estamos procesando tu clip..."):
    """Muestra una barra de progreso animada en gris oscuro dentro de un st.empty()."""
    placeholder.markdown(f"""
<style>
@keyframes _proc_slide {{
  0%   {{ transform: translateX(-100%); }}
  100% {{ transform: translateX(350%); }}
}}
.proc-wrap {{
  padding: 14px 4px 10px;
  text-align: center;
}}
.proc-track {{
  height: 3px;
  background: rgba(255,255,255,0.05);
  border-radius: 4px;
  overflow: hidden;
  margin-bottom: 10px;
}}
.proc-fill {{
  height: 100%;
  width: 35%;
  background: #3f3f46;
  border-radius: 4px;
  animation: _proc_slide 1.6s ease-in-out infinite;
}}
.proc-txt {{
  font-size: 12px;
  color: #52525b;
  font-weight: 500;
  letter-spacing: 0.3px;
}}
</style>
<div class="proc-wrap">
  <div class="proc-track"><div class="proc-fill"></div></div>
  <div class="proc-txt">{texto}</div>
</div>
""", unsafe_allow_html=True)

def extraer_miniatura_local(video_path):
    try:
        cap = cv2.VideoCapture(video_path)
        fps = cap.get(cv2.CAP_PROP_FPS)
        cap.set(cv2.CAP_PROP_POS_FRAMES, int((fps if fps > 0 else 30) * 2)) 
        ret, frame = cap.read()
        cap.release()
        if ret:
            _, buffer = cv2.imencode('.jpg', frame)
            return f"data:image/jpeg;base64,{base64.b64encode(buffer).decode()}"
    except: pass
    return None

def obtener_titulo_oembed(url):
    """
    Obtiene el título de un video de YouTube usando la API pública oEmbed.
    No requiere yt-dlp ni Node.js — solo un request HTTP simple.
    """
    try:
        if not ("youtube.com" in url or "youtu.be" in url):
            return None
        oembed_url = f"https://www.youtube.com/oembed?url={urllib.parse.quote(url)}&format=json"
        req = urllib.request.Request(oembed_url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = __import__('json').loads(resp.read().decode())
            return data.get('title')
    except:
        return None

def obtener_info_rapida(url):
    try:
        if os.path.exists(url): return None, None
        # ✅ Solo metadata — no necesita JS runtime, y player_client:web rompe thumbnails
        _es_yt_info = "youtube.com" in url or "youtu.be" in url
        with yt_dlp.YoutubeDL({'quiet': True, 'ignoreerrors': True, 'skip_download': True, **YTDLP_JS, **_YTDLP_PO_TOKEN_OPTS, **(_cookie_options() if _es_yt_info else {})}) as ydl:
            info = ydl.extract_info(url, download=False)
            if info:
                # Preferir thumbnail de alta calidad
                thumbs = info.get('thumbnails', [])
                best_thumb = max(thumbs, key=lambda t: t.get('width', 0), default={}).get('url') if thumbs else None
                return best_thumb or info.get('thumbnail'), info.get('title', 'Video Detectado')
    except: pass
    return None, None

@st.cache_data(show_spinner=False, ttl=3600)
def obtener_stream_directo(url):
    try:
        if os.path.exists(url): return url
        _es_yt_stream = "youtube.com" in url or "youtu.be" in url
        with yt_dlp.YoutubeDL({'quiet': True, 'ignoreerrors': True, 'format': 'best[ext=mp4]/bestvideo[ext=mp4]+bestaudio/best', **YTDLP_JS, **(_YTDLP_PO_TOKEN_OPTS if _es_yt_stream else {}), **(_cookie_options() if _es_yt_stream else {})}) as ydl:
            info = ydl.extract_info(url, download=False)
            if info and 'url' in info: return info['url']
    except: pass
    return None

# obtener_contexto_clip eliminado — reemplazado por contexto_desde_cache() en analizar_audio

def _extraer_pistas_de_info(info):
    """Extrae pistas de audio de un dict de info ya obtenido por extract_info.
    No hace requests HTTP — usa los datos que ya tenemos."""
    LANG_NAMES_ES = {
        'es': 'Español', 'en': 'Inglés', 'pt': 'Portugués', 'fr': 'Francés',
        'de': 'Alemán', 'it': 'Italiano', 'ja': 'Japonés', 'ko': 'Coreano',
        'zh': 'Chino', 'ar': 'Árabe', 'ru': 'Ruso', 'hi': 'Hindi',
        'id': 'Indonesio', 'tr': 'Turco', 'th': 'Tailandés', 'vi': 'Vietnamita',
        'pl': 'Polaco', 'nl': 'Holandés', 'sv': 'Sueco', 'fil': 'Filipino',
        'uk': 'Ucraniano', 'cs': 'Checo', 'ro': 'Rumano', 'hu': 'Húngaro',
    }
    LANG_NAMES_EN = {
        'es': 'Spanish', 'en': 'English', 'pt': 'Portuguese', 'fr': 'French',
        'de': 'German', 'it': 'Italian', 'ja': 'Japanese', 'ko': 'Korean',
        'zh': 'Chinese', 'ar': 'Arabic', 'ru': 'Russian', 'hi': 'Hindi',
        'id': 'Indonesian', 'tr': 'Turkish', 'th': 'Thai', 'vi': 'Vietnamese',
        'pl': 'Polish', 'nl': 'Dutch', 'sv': 'Swedish', 'fil': 'Filipino',
        'uk': 'Ukrainian', 'cs': 'Czech', 'ro': 'Romanian', 'hu': 'Hungarian',
    }
    _ui_lang = st.session_state.get("language", "en")
    LANG_NAMES = LANG_NAMES_EN if _ui_lang == "en" else LANG_NAMES_ES
    # Nombres en inglés para detectar en format_note
    LANG_DETECT_EN = {
        'spanish': 'es', 'english': 'en', 'portuguese': 'pt', 'french': 'fr',
        'german': 'de', 'italian': 'it', 'japanese': 'ja', 'korean': 'ko',
        'chinese': 'zh', 'arabic': 'ar', 'russian': 'ru', 'hindi': 'hi',
        'indonesian': 'id', 'turkish': 'tr', 'thai': 'th', 'vietnamese': 'vi',
        'polish': 'pl', 'dutch': 'nl', 'swedish': 'sv', 'filipino': 'fil',
        'ukrainian': 'uk', 'czech': 'cs', 'romanian': 'ro', 'hungarian': 'hu',
        'original': 'default',
    }
    if not info:
        return []

    formatos = info.get('formats', [])
    pistas_por_idioma = {}
    audio_total = 0

    for f in formatos:
        vcodec = f.get('vcodec')
        acodec = f.get('acodec')
        
        # Detectar si es formato de audio: vcodec debe ser 'none' o None
        # Y acodec debe existir y no ser 'none'
        es_solo_audio = False
        if (vcodec == 'none' or vcodec is None) and acodec and acodec != 'none':
            es_solo_audio = True
        # También verificar por format_note que contenga 'audio only'
        if not es_solo_audio and 'audio only' in str(f.get('format_note', '')).lower():
            es_solo_audio = True
        if not es_solo_audio:
            continue

        audio_total += 1
        
        # Intentar obtener idioma de MÚLTIPLES campos
        lang = ''
        
        # 1. Campo 'language' (el principal en yt-dlp)
        raw_lang = f.get('language')
        if raw_lang and str(raw_lang).strip().lower() not in ('', 'none', 'und', 'zxx'):
            lang = str(raw_lang).strip().lower()
        
        # 2. Campo 'format_note' — contiene cosas como "medium, English" o "Spanish"
        if not lang and f.get('format_note'):
            note_lower = str(f['format_note']).lower()
            for eng_name, code in LANG_DETECT_EN.items():
                if eng_name in note_lower:
                    lang = code
                    break
        
        # 3. Campo 'format' — puede contener "audio - Spanish"
        if not lang and f.get('format'):
            fmt_lower = str(f['format']).lower()
            for eng_name, code in LANG_DETECT_EN.items():
                if eng_name in fmt_lower:
                    lang = code
                    break
        
        # 4. Campo 'audio_track_id' — YouTube lo usa a veces
        if not lang and f.get('audio_track_id'):
            track_id = str(f['audio_track_id']).strip().lower()
            # audio_track_id puede ser "en.3" o "es.2" etc.
            if '.' in track_id:
                possible_lang = track_id.split('.')[0]
                if len(possible_lang) >= 2 and len(possible_lang) <= 3:
                    lang = possible_lang

        # Normalizar: 'es-419' → 'es', 'pt-BR' → 'pt'
        if '-' in lang:
            lang = lang.split('-')[0]
        
        if not lang or lang in ('und', 'zxx', 'none', '', '-1', '0', '1'):
            lang = 'default'

        # Detectar si es pista original
        is_original = bool(f.get('is_default'))
        lp = f.get('language_preference')
        if isinstance(lp, (int, float)) and lp >= 10:
            is_original = True

        abr = f.get('abr') or f.get('tbr') or 0
        existing = pistas_por_idioma.get(lang)
        if not existing or abr > (existing.get('abr') or 0):
            pistas_por_idioma[lang] = {
                'format_id': f.get('format_id', ''),
                'lang': lang,
                'abr': abr,
                'is_original': is_original,
            }

    print(f"[PISTAS] Audio formats: {audio_total} | Idiomas: {list(pistas_por_idioma.keys())}")

    if len(pistas_por_idioma) < 2:
        return []

    resultado = []
    for lang, datos in pistas_por_idioma.items():
        if lang == 'default':
            nombre = 'Original'
        else:
            nombre = LANG_NAMES.get(lang[:2] if len(lang) >= 2 else lang, lang.upper())
        if datos.get('is_original'):
            nombre += ' ★'
        resultado.append({
            'label': nombre,
            'format_id': datos['format_id'],
            'lang': lang,
            'abr': datos['abr'],
        })

    resultado.sort(key=lambda x: (0 if '★' in x['label'] else 1, x['label']))
    return resultado

def detectar_pistas_audio(url):
    """Fallback: detecta pistas de audio haciendo su propio extract_info."""
    if os.path.exists(url):
        return []
    
    _es_yt_pistas = "youtube.com" in url or "youtu.be" in url
    _pot_pistas = _YTDLP_PO_TOKEN_OPTS if _es_yt_pistas else {}
    # Intentar con y sin JS runtime
    for opts in [
        {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **YTDLP_JS, **_pot_pistas},
        {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **_pot_pistas},
    ]:
        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=False)
            if info:
                resultado = _extraer_pistas_de_info(info)
                if resultado:
                    return resultado
        except Exception as e:
            print(f"[PISTAS-FALLBACK] Intento falló: {e}")
            continue
    return []


def resolver_url_compartida(url):
    """Resuelve URLs acortadas/share de Facebook a la URL real del video.
    Facebook share/v/ URLs no son soportadas por yt-dlp, hay que seguir el redirect."""
    # 🔒 SEGURIDAD: Solo seguir redirects de dominios conocidos
    if not any(d in url for d in ['facebook.com', 'fb.watch', 'tiktok.com', 'instagram.com']):
        return url
    if "facebook.com/share/v/" in url or "facebook.com/share/r/" in url:
        try:
            import urllib.request
            req = urllib.request.Request(url, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
            })
            resp = urllib.request.urlopen(req, timeout=10)
            url_real = resp.geturl()
            if url_real != url and ("facebook.com" in url_real or "fb.watch" in url_real):
                print(f"🔗 URL share resuelta: {url} → {url_real}")
                return url_real
        except Exception as e:
            print(f"⚠️ No se pudo resolver URL share: {e}")
    return url

def descargar_inteligente(url, solo_audio=False, calidad_alta=False, start=None, end=None, pista_audio_id=None):
    # 🔒 SEGURIDAD: Validar URL antes de cualquier descarga/subprocess
    url_limpia, es_valida, msg_error = validar_url(url)
    if not es_valida:
        log_seguridad("DESCARGA_BLOQUEADA", f"{msg_error} | URL: {url[:80]}")
        st.error(f"🔒 {msg_error}")
        return None
    url = url_limpia
    
    # Resolver URLs de share de Facebook antes de todo
    if "share/" in url:
        url = resolver_url_compartida(url)
    
    if os.path.exists(url):
        url = os.path.abspath(url)
        if solo_audio:
            output_wav = os.path.join(carpeta_actual, f"temp_local_{SID}.wav")
            cmd = [ffmpeg_exe, "-y"]
            if start is not None and end is not None:
                cmd.extend(["-ss", str(start), "-to", str(end)])
            cmd.extend(["-i", url, "-threads", str(CPU_THREADS), "-vn", "-acodec", "pcm_s16le", "-ar", "16000", "-ac", "1", output_wav])
            run_ffmpeg(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return output_wav
        else:
            return url

    id_video   = obtener_id_video(url)
    es_corte   = start is not None and end is not None and not solo_audio
    sufijo_calidad = (f"_CUT_{int(start)}_{int(end)}{'_HQ' if calidad_alta else '_NQ'}" if es_corte
                      else ("" if solo_audio else ("_HQ" if calidad_alta else "_NQ")))

    for p in ["*.part", "*.ytdl"]:
        for f in glob.glob(os.path.join(carpeta_cache, p)):
            try: os.remove(f)
            except: pass

    # Opciones base — sin delays para descarga de clip (evita minutos extra en DASH)
    es_yt = "youtube.com" in url or "youtu.be" in url
    es_fb = "facebook.com" in url or "fb.watch" in url
    es_tiktok = "tiktok.com" in url
    es_ig = "instagram.com" in url
    
    opciones_base = {
        'force_ipv4': True,
        'ffmpeg_location': carpeta_actual,
        'quiet': False,
        'no_warnings': False,
        # nocheckcertificate eliminado — mantener verificación SSL activa
        'ignoreerrors': True,
        'no_continue': True,
        'overwrites': True,
        **YTDLP_JS,
        # 🔑 PO Token: inyectado solo para YouTube (evita 403 / "confirm you're not a bot")
        **(_YTDLP_PO_TOKEN_OPTS if es_yt else {}),
        **(_cookie_options() if es_yt else {}),
    }


    # 🔊 IDIOMA DE AUDIO: si no hay pista específica, usar preferencia de idioma
    # Esto evita que YouTube descargue audio en idioma incorrecto (ej: MrBeast)
    if not pista_audio_id and es_yt:
        _idioma_pref = st.session_state.get('idioma_iso_global', 'es')
        opciones_base['format_sort'] = [f'lang:{_idioma_pref}']
        print(f"[AUDIO] Preferencia de idioma: {_idioma_pref}")
    
    # Headers específicos por plataforma — YouTube referer rompe Facebook/TikTok
    if es_yt:
        opciones_base['referer'] = 'https://www.youtube.com/'
        opciones_base['http_headers'] = {
            'User-Agent': 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36',
            'Accept-Language': 'es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7',
        }
    elif es_fb:
        opciones_base['http_headers'] = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        }
    # TikTok/Instagram/otros: sin headers custom (yt-dlp los maneja bien solo)
    # Solo poner delays si NO es descarga de clip y NO es solo_audio
    # (en clips DASH hace decenas de requests — 1-4s cada uno = minutos de espera)
    if not es_corte and not solo_audio:
        opciones_base['sleep_interval']          = 1
        opciones_base['max_sleep_interval']      = 4
        opciones_base['sleep_interval_requests'] = 1

    # Con EJS solver, 'default' funciona para todo — mweb/android/ios son legacy
    estrategias = ['default']
    archivo_final = None
    exito = False

    for cliente in estrategias:
        if exito: break
        opciones = dict(opciones_base)

        if es_corte:
            _audio_fmt = pista_audio_id if pista_audio_id else "bestaudio[ext=m4a]"
            if calidad_alta:
                _fmt_str = f'bestvideo[height<=1080][ext=mp4]+{_audio_fmt}/bestvideo[height<=1080]+bestaudio/best[height<=1080]'
            else:
                _fmt_str = f'bestvideo[height<=720][ext=mp4]+{_audio_fmt}/bestvideo[height<=720]+bestaudio/best[height<=720]'

            _out_path = os.path.join(carpeta_cache, f"{id_video}{sufijo_calidad}.mp4")

            # ── Cache hit: clip ya descargado en una exportación previa ──
            if os.path.exists(_out_path) and os.path.getsize(_out_path) > 10000:
                print(f"[CACHE] Clip ya descargado, reutilizando: {_out_path}")
                archivo_final = _out_path
                exito = True
                break

            if not es_yt:
                # Facebook/TikTok/Instagram: descargar completo y cortar local
                _fmt_str = 'best[ext=mp4]/best' if not calidad_alta else 'bestvideo+bestaudio/best'
                _full_path = os.path.join(carpeta_cache, f"{id_video}_full.%(ext)s")
                opciones['format'] = _fmt_str
                opciones['merge_output_format'] = 'mp4'
                opciones['outtmpl'] = _full_path
                try:
                    with yt_dlp.YoutubeDL(opciones) as ydl:
                        ydl.download([url])
                    bajados_full = glob.glob(_full_path.replace("%(ext)s", "*"))
                    if bajados_full and os.path.getsize(bajados_full[0]) > 5000:
                        _dur = end - start
                        _cmd_cut = [ffmpeg_exe, "-y", "-ss", str(start), "-t", str(_dur),
                                    "-i", bajados_full[0], "-c", "copy", "-avoid_negative_ts", "1", _out_path]
                        run_ffmpeg(_cmd_cut, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                        if os.path.exists(_out_path) and os.path.getsize(_out_path) > 5000:
                            archivo_final = _out_path
                            exito = True
                        try: os.remove(bajados_full[0])
                        except: pass
                except Exception as _e:
                    print(f"⚠️ Descarga completa falló: {_e}")
            else:
                # YouTube RÁPIDO: obtener URL directa → ffmpeg corta con 1 request HTTP
                try:
                    _info_opts = {**opciones, 'format': _fmt_str, 'quiet': True, 'skip_download': True}
                    with yt_dlp.YoutubeDL(_info_opts) as _ydl:
                        _info = _ydl.extract_info(url, download=False)
                    if _info:
                        _req = _info.get('requested_formats') or []
                        _url_v = None; _url_a = None; _hdrs = {}
                        for _rf in _req:
                            if _rf.get('vcodec','none') != 'none' and not _url_v:
                                _url_v = _rf.get('url')
                                _hdrs = _rf.get('http_headers', {})
                            elif _rf.get('acodec','none') != 'none' and _rf.get('vcodec','none') == 'none' and not _url_a:
                                _url_a = _rf.get('url')
                        if not _url_v:
                            _url_v = _info.get('url')
                            _hdrs = _info.get('http_headers', {})
                            _url_a = None
                        if _url_v:
                            _dur = end - start
                            _cmd = [ffmpeg_exe, "-y"]
                            if _hdrs:
                                _hdr_str = "\r\n".join(f"{k}: {v}" for k, v in _hdrs.items()) + "\r\n"
                                _cmd += ["-headers", _hdr_str]
                            _cmd += ["-ss", str(start), "-t", str(_dur), "-i", _url_v]
                            if _url_a:
                                _cmd += ["-ss", str(start), "-t", str(_dur), "-i", _url_a]
                            _cmd += ["-c:v", "copy", "-c:a", "aac", "-avoid_negative_ts", "1", _out_path]
                            _res = run_ffmpeg(_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=25)
                            if _res.returncode == 0 and os.path.exists(_out_path) and os.path.getsize(_out_path) > 10000:
                                archivo_final = _out_path
                                exito = True
                except Exception as _e:
                    print(f"⚠️ CDN directo falló ({_e}), usando fallback...")

                # Fallback YouTube: download_ranges con formato single-file (respeta rango exacto)
                if not exito:
                    opciones['download_ranges'] = download_range_func(None, [(start, end)])
                    opciones['force_keyframes_at_cuts'] = True
                    # Formato single-file: no DASH, no combinar streams → respeta el rango exacto
                    opciones['format'] = 'best[height<=1080][ext=mp4]/best[height<=1080]/best[ext=mp4]/best' if calidad_alta else 'best[height<=720][ext=mp4]/best[height<=720]/best[ext=mp4]/best'
                    opciones['merge_output_format'] = 'mp4'
                    opciones['outtmpl'] = os.path.join(carpeta_cache, f"{id_video}{sufijo_calidad}.%(ext)s")

        elif solo_audio:
            raw_path = os.path.join(carpeta_cache, f"temp_raw_audio_{SID}.%(ext)s")
            opciones['outtmpl'] = raw_path
            _fmt_a = f"{pista_audio_id}/bestaudio[ext=m4a]/bestaudio/best" if pista_audio_id else 'bestaudio[ext=m4a]/bestaudio/best'
            opciones['format']  = _fmt_a

        else:
            opciones['format'] = 'bestvideo[height<=1080][ext=mp4]+bestaudio[ext=m4a]/bestvideo[height<=1080]+bestaudio/best[height<=1080]/best'
            if calidad_alta: opciones['merge_output_format'] = 'mp4'
            opciones['outtmpl'] = os.path.join(carpeta_cache, f"{id_video}{sufijo_calidad}.%(ext)s")
            cached = verificar_cache(id_video, sufijo_calidad)
            if cached and os.path.getsize(cached) > 1000: return cached

        if exito:
            break  # Ya se descargó exitosamente

        try:
            with yt_dlp.YoutubeDL(opciones) as ydl:
                ydl.download([url])

            if solo_audio:
                bajados = glob.glob(os.path.join(carpeta_cache, f"temp_raw_audio_{SID}.*"))
                if bajados:
                    raw_file   = bajados[0]
                    output_wav = os.path.join(carpeta_actual, f"temp_analisis_{SID}.wav")
                    cmd_audio  = [ffmpeg_exe, "-y"]
                    if start is not None and end is not None:
                        cmd_audio.extend(["-ss", str(start), "-to", str(end)])
                    cmd_audio.extend(["-i", raw_file, "-threads", str(CPU_THREADS), "-ar", "16000", "-ac", "1", output_wav])
                    run_ffmpeg(cmd_audio, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if os.path.exists(output_wav): archivo_final = output_wav; exito = True
                    try: os.remove(raw_file)
                    except: pass
            else:
                encontrados = glob.glob(os.path.join(carpeta_cache, f"{id_video}{sufijo_calidad}.*"))
                if encontrados and os.path.getsize(encontrados[0]) > 1000:
                    archivo_final = encontrados[0]; exito = True
        except Exception as ex:
            print(f"WARNING descarga cliente={cliente}: {ex}")

    if not exito: st.error(t('download_error')); return None
    return archivo_final

def convertir_a_segundos(texto):
    try:
        # 🔒 SEGURIDAD: Solo permitir dígitos y : en tiempos
        texto = str(texto).strip()
        if not re.match(r'^[\d:.]+$', texto):
            return 0
        p = texto.split(':')
        if len(p)==1: return int(float(p[0]))
        elif len(p)==2: return int(p[0])*60 + int(p[1])
        elif len(p)==3: return int(p[0])*3600 + int(p[1])*60 + int(p[2])
        return 0
    except: return 0

def segundos_a_texto(s):
    m, s = divmod(int(s), 60)
    return f"{m}:{s:02d}"

def animacion_texto(texto):
    return f"""<div class="wave-container"><div class="wave-loader"><div class="wave-bar"></div><div class="wave-bar"></div><div class="wave-bar"></div><div class="wave-bar"></div><div class="wave-bar"></div></div><span class="wave-text">{texto}</span></div>"""

def formato_tiempo_ass(seconds):
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    cs = int((s - int(s)) * 100)
    return f"{int(h)}:{int(m):02d}:{int(s):02d}.{cs:02d}"

def hex_to_ass_color(hex_color):
    hex_color = hex_color.lstrip('#')
    if len(hex_color) == 6:
        r, g, b = hex_color[0:2], hex_color[2:4], hex_color[4:6]
        return f"&H00{b}{g}{r}&"
    return "&H00FFFF&"

def generar_titulos_ia(texto_clip, titulo_video, categoria="Entretenimiento 🍿", idioma_res="Español", local_client=None, gpt4o_model=None):
    basura = ["Clipto", "Downloader", "y2mate", "SaveFrom", ".mp4", "mp4", "Download", "Video", "AI"]
    for b in basura: titulo_video = titulo_video.replace(b, "").strip()

    if not texto_clip or len(texto_clip) < 5: return ["🔥 MOMENTO EPICO", "😱 TIENES QUE VERLO", "Clip interesante detectado.", "#Viral #Video", "Clip con alta retención detectado."]
    try:
        persona = PROMPTS_DINAMICOS.get(categoria, PROMPTS_DINAMICOS["Entretenimiento 🍿"]) if categoria else PROMPTS_DINAMICOS["Entretenimiento 🍿"]
        
        system_prompt = f"""{persona}
Genera títulos para un clip de video basándote SOLO en lo que se dice en el clip.
Reglas estrictas:
- SIN emojis en ningún título
- SIN frases genéricas como "el día que", "cómo X cambió todo", "lo que nadie sabe"
- Los títulos deben mencionar detalles ESPECÍFICOS del clip (nombres, fechas, cifras, hechos concretos)
- Estilo directo, periodístico, como un titular de noticia o documental
Responde SOLO con un JSON válido, sin texto adicional:
{{"t1": "titular directo con dato concreto del clip, máximo 7 palabras", "t2": "pregunta o dato sorprendente específico del clip, máximo 7 palabras", "res": "resumen máximo 5 palabras", "hash": "3 hashtags relevantes sin emojis", "why": "en 1-2 frases explica qué momento específico del clip lo hace viral"}}"""

        user_prompt = f"IDIOMA: {idioma_res}. VIDEO: \"{titulo_video[:60]}\". CLIP: \"{texto_clip[:500]}\""
        
        client = local_client if local_client is not None else get_chat_client()
        _model = gpt4o_model if gpt4o_model is not None else OLLAMA_MODEL
        response = client.chat.completions.create(
            model=_model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            temperature=0.3,
            max_tokens=300,
            response_format={"type": "json_object"}
        )
        
        resultado = json.loads(response.choices[0].message.content)
        t1 = resultado.get("t1", f"🔥 {titulo_video[:40]}...").replace('"', '').replace('*', '')
        t2 = resultado.get("t2", "⚡ Viral Moment").replace('"', '').replace('*', '')
        res = resultado.get("res", texto_clip[:100] + "...")
        hash_tag = resultado.get("hash", "#Viral #Video")
        why_text = resultado.get("why", "Pico de energía máximo detectado.")
        return [t1, t2, res, hash_tag, why_text]
    except Exception as e:
        print(f"[OLLAMA] Error títulos: {e}")
        return [f"🔥 {titulo_video[:20]}", "⚡ Video Viral", "Clip detectado automáticamente.", "#Viral", "Pico de energía máximo detectado."]

def generar_meta_ia(texto_clip, titulo_video, categoria="Entretenimiento 🍿", idioma_res="Español", local_client=None, gpt4o_model=None):
    """Genera solo resumen, hashtags y razón viral sin títulos. Usado en plan Free."""
    if not texto_clip or len(texto_clip) < 5:
        return ["Clip detectado.", "#Viral #Video", "Pico de energía detectado."]
    try:
        persona = PROMPTS_DINAMICOS.get(categoria, PROMPTS_DINAMICOS["Entretenimiento 🍿"]) if categoria else PROMPTS_DINAMICOS["Entretenimiento 🍿"]
        system_prompt = f"""{persona}
Analiza este clip y responde SOLO con un JSON válido, sin texto adicional:
{{"res": "resumen máximo 5 palabras", "hash": "3 hashtags relevantes sin emojis", "why": "en 1-2 frases explica qué momento específico del clip lo hace viral"}}"""
        user_prompt = f"IDIOMA: {idioma_res}. VIDEO: \"{titulo_video[:60]}\". CLIP: \"{texto_clip[:500]}\""
        client = local_client if local_client is not None else get_chat_client()
        _model = gpt4o_model if gpt4o_model is not None else OLLAMA_MODEL
        response = client.chat.completions.create(
            model=_model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            temperature=0.3,
            max_tokens=150,
            response_format={"type": "json_object"}
        )
        resultado = json.loads(response.choices[0].message.content)
        res      = resultado.get("res", texto_clip[:100])
        hash_tag = resultado.get("hash", "#Viral #Video")
        why_text = resultado.get("why", "Pico de energía máximo detectado.")
        return [res, hash_tag, why_text]
    except Exception as e:
        print(f"[OLLAMA FREE] Error meta: {e}")
        return ["Clip detectado.", "#Viral #Video", "Pico de energía detectado."]


def _detectar_cara_en_zona(detections, cam_zona):
    """Filtra detecciones por zona. Usa margen amplio para no perder webcams en bordes."""
    if not cam_zona or not detections:
        return detections
    # Margen amplio: la webcam puede ocupar hasta ~40% del frame desde la esquina
    _zf = {"bottom-right": lambda cx,cy: cx > 0.35 and cy > 0.35,
           "bottom-left":  lambda cx,cy: cx < 0.65 and cy > 0.35,
           "top-right":    lambda cx,cy: cx > 0.35 and cy < 0.65,
           "top-left":     lambda cx,cy: cx < 0.65 and cy < 0.65}.get(cam_zona)
    if not _zf:
        return detections
    zone_dets = [d for d in detections if _zf(
        d.location_data.relative_bounding_box.xmin + d.location_data.relative_bounding_box.width / 2,
        d.location_data.relative_bounding_box.ymin + d.location_data.relative_bounding_box.height / 2)]
    return zone_dets if zone_dets else None  # None = no encontró, NO fallback al juego

def _coordenadas_fallback_zona(cam_zona):
    """Devuelve coordenadas fijas de la esquina cuando no se detecta cara."""
    _defaults = {
        "bottom-right": (0.85, 0.85, 0.12, 0.15),
        "bottom-left":  (0.15, 0.85, 0.12, 0.15),
        "top-right":    (0.85, 0.15, 0.12, 0.15),
        "top-left":     (0.15, 0.15, 0.12, 0.15),
    }
    return _defaults.get(cam_zona, (0.5, 0.3, 0.2, 0.2))

def obtener_datos_cara(video_path, start_time=None, end_time=None, cam_zona=None):
    mp_face = mp.solutions.face_detection
    cap = cv2.VideoCapture(video_path)
    fps = cap.get(cv2.CAP_PROP_FPS)
    if fps == 0: fps = 30
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    start_frame = int(start_time * fps) if start_time is not None else 0
    end_frame = int(end_time * fps) if end_time is not None else total_frames

    if start_frame >= total_frames: start_frame = 0
    if end_frame > total_frames: end_frame = total_frames

    num_samples = 20
    pts = list(range(start_frame, end_frame)) if (end_frame - start_frame) < num_samples else np.linspace(start_frame, end_frame - 5, num_samples, dtype=int)

    cx_list = []; cy_list = []; w_list = []; h_list = []

    # model_selection=1: detecta caras lejanas/pequeñas (webcams en esquinas)
    # Resolución 75% cuando hay cam_zona para no perder webcams pequeñas
    _scale = 0.75 if cam_zona else 0.5
    _model = 1 if cam_zona else 0

    with mp_face.FaceDetection(model_selection=_model, min_detection_confidence=0.45) as fd:
        for p in pts:
            cap.set(cv2.CAP_PROP_POS_FRAMES, p)
            ret, img = cap.read()
            if not ret: continue
            small_img = cv2.resize(img, (0, 0), fx=_scale, fy=_scale)
            res = fd.process(cv2.cvtColor(small_img, cv2.COLOR_BGR2RGB))
            if res.detections:
                _candidates = _detectar_cara_en_zona(res.detections, cam_zona)
                if _candidates is None:
                    # cam_zona activo pero NO encontró caras en esa zona → ignorar frame
                    continue
                best_detection = max(_candidates, key=lambda d: d.score[0])
                box = best_detection.location_data.relative_bounding_box
                cx_list.append(box.xmin + box.width/2)
                cy_list.append(box.ymin + box.height/2)
                w_list.append(box.width)
                h_list.append(box.height)
    cap.release()

    if cx_list:
        avg_x = np.median(cx_list)
        avg_y = np.median(cy_list)
        avg_w_rel = np.median(w_list)
        avg_h_rel = np.median(h_list)
    elif cam_zona:
        # No detectó cara pero tiene zona → usar coordenadas de la esquina, NO del centro/juego
        avg_x, avg_y, avg_w_rel, avg_h_rel = _coordenadas_fallback_zona(cam_zona)
        print(f"⚠️ No se detectó cara en zona '{cam_zona}', usando posición fija de esquina")
    else:
        avg_x, avg_y, avg_w_rel, avg_h_rel = 0.5, 0.3, 0.2, 0.2
    return avg_x, avg_y, avg_w_rel, avg_h_rel


def obtener_tracking_cara(video_path, start_time, end_time, cam_zona=None):
    """
    Tracking suave: muestrea la cara cada ~1.5s y retorna keyframes (t, cx_rel).
    Suaviza con moving average para evitar saltos.
    Retorna lista de (time_offset_seconds, cx_relative) o None si falla.
    ~5-10s extra de procesamiento para un clip de 60s.
    """
    mp_face = mp.solutions.face_detection
    cap = cv2.VideoCapture(video_path)
    fps = cap.get(cv2.CAP_PROP_FPS)
    if fps == 0: fps = 30
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    
    start_frame = int(start_time * fps) if start_time is not None else 0
    end_frame = int(end_time * fps) if end_time is not None else total_frames
    if start_frame >= total_frames: start_frame = 0
    if end_frame > total_frames: end_frame = total_frames
    
    duracion = (end_frame - start_frame) / fps
    if duracion < 3: return None  # clip muy corto, no vale la pena
    
    # Muestrear cada 1.5s → ~40 muestras para 60s de clip
    intervalo_s = 1.5
    num_samples = max(4, int(duracion / intervalo_s))
    pts = np.linspace(start_frame, end_frame - 2, num_samples, dtype=int)
    
    keyframes = []  # (time_offset, cx_rel)
    # Fallback inicial: si hay cam_zona, usar X de esa esquina en vez del centro (juego)
    last_cx = _coordenadas_fallback_zona(cam_zona)[0] if cam_zona else 0.5
    
    _scale = 0.75 if cam_zona else 0.5
    _model = 1 if cam_zona else 0

    with mp_face.FaceDetection(model_selection=_model, min_detection_confidence=0.45) as fd:
        for p in pts:
            cap.set(cv2.CAP_PROP_POS_FRAMES, p)
            ret, img = cap.read()
            if not ret:
                keyframes.append(((p - start_frame) / fps, last_cx))
                continue
            small_img = cv2.resize(img, (0, 0), fx=_scale, fy=_scale)
            res = fd.process(cv2.cvtColor(small_img, cv2.COLOR_BGR2RGB))
            if res.detections:
                _candidates_t = _detectar_cara_en_zona(res.detections, cam_zona)
                if _candidates_t is None:
                    # No hay cara en la zona → mantener última posición, NO usar cara del juego
                    cx = last_cx
                else:
                    best = max(_candidates_t, key=lambda d: d.score[0])
                    box = best.location_data.relative_bounding_box
                    cx = box.xmin + box.width / 2
                    last_cx = cx
            else:
                cx = last_cx  # mantener última posición conocida
            keyframes.append(((p - start_frame) / fps, cx))
    cap.release()
    
    if len(keyframes) < 3: return None
    
    # ── Suavizado: moving average ventana 3 para eliminar jitter ──
    cx_vals = [kf[1] for kf in keyframes]
    smooth = []
    for i in range(len(cx_vals)):
        lo = max(0, i - 1)
        hi = min(len(cx_vals), i + 2)
        smooth.append(np.mean(cx_vals[lo:hi]))
    
    result = [(keyframes[i][0], smooth[i]) for i in range(len(keyframes))]
    
    # ── Si la cara casi no se mueve, retornar None (crop fijo es suficiente) ──
    cx_range = max(smooth) - min(smooth)
    if cx_range < 0.05:  # menos del 5% de movimiento → no vale la pena tracking
        print(f"🎯 Cara estática (rango={cx_range:.3f}), usando crop fijo")
        return None
    
    print(f"🎯 Tracking: {len(result)} keyframes, rango X={cx_range:.3f}")
    return result


def generar_crop_tracking_expr(keyframes, iw, ih, crop_w):
    """
    Genera una expresión ffmpeg para crop X que interpola linealmente entre keyframes.
    Usa nested if(lt(t,...), lerp, ...) para crear movimiento suave.
    
    keyframes: lista de (time_offset_s, cx_relative)
    Retorna: string con la expresión ffmpeg para el parámetro x del crop
    """
    if not keyframes or len(keyframes) < 2:
        return str(int((iw - crop_w) / 2))  # centrado
    
    max_x = iw - crop_w  # límite derecho
    
    # Calcular crop_x para cada keyframe
    points = []
    for t, cx_rel in keyframes:
        raw_x = (cx_rel * iw) - (crop_w / 2)
        clamped_x = max(0, min(max_x, raw_x))
        points.append((t, int(clamped_x)))
    
    # Construir expresión anidada: if(lt(t,t1), lerp(x0,x1,t), if(lt(t,t2), ...))
    # Desde el ÚLTIMO keyframe hacia atrás (nested ifs)
    expr = str(points[-1][1])  # valor por defecto = último keyframe
    
    for i in range(len(points) - 2, -1, -1):
        t0, x0 = points[i]
        t1, x1 = points[i + 1]
        dt = t1 - t0
        if dt < 0.01: dt = 0.01  # evitar división por 0
        
        # Interpolación lineal: x0 + (x1-x0) * (t-t0) / (t1-t0)
        lerp = f"({x0}+({x1}-{x0})*(t-{t0:.2f})/{dt:.2f})"
        expr = f"if(lt(t,{t1:.2f}),{lerp},{expr})"
    
    # Clamp final para seguridad
    expr = f"min(max(0,{expr}),{max_x})"
    
    return expr


def analizar_timeline_podcast(audio_path, duracion_clip, fps=30):
    """
    Analiza el audio del clip para decidir frame a frame:
    - SPLIT: ambos lados visibles (reacción, silencio, overlap)
    - LEFT:  solo persona izquierda hablando → vertical izquierda
    - RIGHT: solo persona derecha hablando  → vertical derecha

    Retorna lista de segmentos: [{'t_start':0, 't_end':8.2, 'modo':'split'}, ...]
    Usa solo RMS (lo que ya tenemos) sin librerías extra.
    """
    try:
        y, sr = librosa.load(audio_path, sr=16000, mono=False)
    except:
        return None

    if y.ndim == 1:
        return None  # mono — fallback a split fijo

    ch_left  = y[0]
    ch_right = y[1]

    # ── Umbral RELATIVO al nivel del audio (funciona con cualquier volumen) ──
    ventana  = int(sr * 0.5)   # ventana de 0.5s
    n_frames = int(duracion_clip / 0.5)

    # Calcular RMS global para normalizar umbrales
    rms_l_global = float(np.sqrt(np.mean(ch_left  ** 2))) + 1e-9
    rms_r_global = float(np.sqrt(np.mean(ch_right ** 2))) + 1e-9
    rms_global   = (rms_l_global + rms_r_global) / 2

    umbral_silencio = rms_global * 0.25  # < 25% del promedio = silencio
    ratio_dominio   = 1.8                # uno es 1.8x más fuerte que el otro

    timeline  = []
    prev_modo = None
    seg_start = 0.0

    for i in range(n_frames):
        t = i * 0.5
        s = i * ventana
        e = s + ventana

        rms_l = float(np.sqrt(np.mean(ch_left[s:e]  ** 2))) if e <= len(ch_left)  else 0.0
        rms_r = float(np.sqrt(np.mean(ch_right[s:e] ** 2))) if e <= len(ch_right) else 0.0

        silencio = rms_l < umbral_silencio and rms_r < umbral_silencio

        if silencio:
            modo = "split"
        elif rms_l > rms_r * ratio_dominio:
            modo = "left"
        elif rms_r > rms_l * ratio_dominio:
            modo = "right"
        else:
            modo = "split"

        if modo != prev_modo:
            if prev_modo is not None:
                timeline.append({'t_start': seg_start, 't_end': t, 'modo': prev_modo})
            seg_start = t
            prev_modo = modo

    if prev_modo:
        timeline.append({'t_start': seg_start, 't_end': duracion_clip, 'modo': prev_modo})

    # ── Suavizar: fusionar segmentos cortos < 2s con el vecino ──
    MIN_SEG = 2.0
    suavizado = []
    for seg in timeline:
        dur = seg['t_end'] - seg['t_start']
        if dur < MIN_SEG and suavizado:
            suavizado[-1]['t_end'] = seg['t_end']
        else:
            suavizado.append(dict(seg))

    print(f"🎙️ Timeline podcast: {len(suavizado)} segmentos | umbral={umbral_silencio:.4f}")
    for s in suavizado:
        print(f"   {s['modo']:5s}  {s['t_start']:.1f}s → {s['t_end']:.1f}s")

    return suavizado if suavizado else None


def construir_filtro_podcast_inteligente(timeline, iw, ih):
    """
    Convierte el timeline en un filtro ffmpeg usando trim+concat por segmento.
    Cada segmento se recorta, se le aplica el crop correcto, y se concatenan.

    ✅ 100% confiable — no usa overlay+enable (que congela frames al desactivarse)
    ✅ Funciona con cualquier número de segmentos
    ✅ Salida siempre 1080x1920

    Retorna (filtro_complejo, es_valido)
    """
    if not timeline:
        return None, False

    n = len(timeline)
    parts = []
    out_labels = []

    # Split el input en N copias (una por segmento)
    split_outs = "".join(f"[vin{i}]" for i in range(n))
    parts.append(f"[0:v]split={n}{split_outs}")

    for i, seg in enumerate(timeline):
        ts   = f"{seg['t_start']:.3f}"
        te   = f"{seg['t_end']:.3f}"
        modo = seg['modo']
        trim = f"trim=start={ts}:end={te},setpts=PTS-STARTPTS"

        if modo == 'split':
            # Ambas personas → mitad izquierda arriba, mitad derecha abajo
            parts.append(f"[vin{i}]{trim},split[vsp{i}a][vsp{i}b]")
            parts.append(f"[vsp{i}a]crop=iw/2:ih:0:0,scale=1080:960:flags=lanczos[vtop{i}]")
            parts.append(f"[vsp{i}b]crop=iw/2:ih:iw/2:0,scale=1080:960:flags=lanczos[vbot{i}]")
            parts.append(f"[vtop{i}][vbot{i}]vstack=inputs=2[vout{i}]")
        elif modo == 'left':
            # Solo persona izquierda → zoom a pantalla completa
            parts.append(f"[vin{i}]{trim},crop=iw/2:ih:0:0,scale=1080:1920:flags=lanczos[vout{i}]")
        else:  # right
            # Solo persona derecha → zoom a pantalla completa
            parts.append(f"[vin{i}]{trim},crop=iw/2:ih:iw/2:0,scale=1080:1920:flags=lanczos[vout{i}]")

        out_labels.append(f"[vout{i}]")

    # Concatenar todos los segmentos en orden
    concat_in = "".join(out_labels)
    parts.append(f"{concat_in}concat=n={n}:v=1:a=0")

    return ";".join(parts), True


# ── OUTRO BRANDING: video de cierre generado 100% con FFmpeg ─────────────────
def _render_outro_logo(icon_size, target_w, target_h, cx, cy,
                       logo_scale, logo_rotate, logo_opacity):
    """Renderiza el logo (círculo blanco con T negra) escalado, rotado y con opacidad
    sobre un canvas transparente del tamaño del video. Devuelve un Image RGBA."""
    from PIL import Image, ImageDraw
    # Canvas extra grande para no recortar al rotar/escalar
    canvas = max(int(icon_size * 1.6), int(icon_size * abs(logo_scale) * 1.6))
    canvas += canvas % 2
    layer = Image.new('RGBA', (canvas, canvas), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)

    margin = (canvas - icon_size) // 2
    # Círculo blanco
    d.ellipse((margin, margin, margin + icon_size, margin + icon_size),
              fill=(255, 255, 255, 255))

    # T negra (2 rounded rects, viewBox 33x33)
    s = icon_size / 33.0
    # Bar: x=3 y=3.5 w=27 h=7.5 rx=3.75
    bx = margin + int(3 * s);  by = margin + int(3.5 * s)
    bw = int(27 * s);          bh = int(7.5 * s)
    br = max(1, int(3.75 * s))
    d.rounded_rectangle((bx, by, bx + bw, by + bh), radius=br, fill=(0, 0, 0, 255))
    # Stem: x=12.5 y=11 w=8 h=18.5 rx=4
    sx = margin + int(12.5 * s); sy = margin + int(11 * s)
    sw = int(8 * s);             sh = int(18.5 * s)
    sr = max(1, int(4 * s))
    d.rounded_rectangle((sx, sy, sx + sw, sy + sh), radius=sr, fill=(0, 0, 0, 255))

    # Escala
    if abs(logo_scale - 1.0) > 0.01:
        new_size = max(2, int(canvas * logo_scale))
        new_size += new_size % 2
        if new_size < 2:
            return Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
        layer = layer.resize((new_size, new_size), Image.LANCZOS)

    # Rotación
    if abs(logo_rotate) > 0.3:
        layer = layer.rotate(logo_rotate, resample=Image.BICUBIC, expand=False)

    # Opacidad
    if logo_opacity < 0.99:
        a = layer.split()[3]
        a = a.point(lambda p: int(p * logo_opacity))
        layer.putalpha(a)

    out = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
    px = cx - layer.width // 2
    py = cy - layer.height // 2
    out.paste(layer, (px, py), layer)
    return out


def generar_outro_video(target_w, target_h, calidad_crf=23, preset_velocidad="medium"):
    """
    Outro Negro+Blanco renderizado frame-by-frame con PIL para fidelidad pixel-perfecta
    al preview HTML (preview_outro.html). Reproduce:
      - 3 líneas blancas que contraen y desaparecen
      - Glow blanco difuminado pulsante detrás del logo
      - Logo (círculo blanco con T negra) con animación logoSting (pop + bounce + rotación)
      - Brand "Tysha" + "Clip" (Clip más tenue) con slide-up
      - Línea decorativa expandiéndose
      - URL "TyshaClip" tracking ancho
      - Fade a negro al final
    Cachea el outro por resolución (`outro_<w>x<h>_v2.mp4`).
    """
    cache_name = f"outro_{target_w}x{target_h}_v2.mp4"
    ruta_outro = os.path.join(carpeta_cache, cache_name)

    if os.path.exists(ruta_outro) and os.path.getsize(ruta_outro) > 5000:
        print(f"♻️ [OUTRO] Reutilizando: {cache_name}")
        return ruta_outro

    try:
        from PIL import Image, ImageDraw, ImageFont, ImageFilter
    except ImportError:
        print("⚠️ [OUTRO] Pillow no disponible, omitiendo outro")
        return None

    bold_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/msttcorefonts/Arial_Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
    ]
    bold_path = next((p for p in bold_paths if os.path.exists(p)), None)
    if not bold_path:
        print("⚠️ [OUTRO] Sin fuente bold, omitiendo")
        return None

    fps = 30
    duration = 3.0
    total_frames = int(fps * duration)

    name_size = max(18, int(target_w * 0.063))
    url_size  = max(10, int(target_w * 0.022))
    f_name = ImageFont.truetype(bold_path, name_size)
    f_url  = ImageFont.truetype(bold_path, url_size)

    icon_size = int(target_w * 0.22); icon_size += icon_size % 2
    icon_cx   = target_w // 2
    icon_cy   = target_h // 2 - int(target_h * 0.04)

    name_y = icon_cy + icon_size // 2 + int(target_h * 0.030)
    deco_y = name_y + name_size + int(target_h * 0.014)
    url_y  = deco_y + int(target_h * 0.020)

    deco_w_max = int(target_w * 0.20)
    line_w_max = int(target_w * 0.42)

    frame_dir = os.path.join(carpeta_cache, f"_outro_frames_{target_w}x{target_h}_tmp")
    if os.path.exists(frame_dir):
        shutil.rmtree(frame_dir, ignore_errors=True)
    os.makedirs(frame_dir, exist_ok=True)

    def _ease_out_expo(x):
        return 1 - math.pow(2, -10 * x) if x < 1 else 1

    print(f"🎬 [OUTRO] Generando {total_frames} frames @ {target_w}x{target_h}...")

    for i in range(total_frames):
        t = i / fps
        p = t / duration

        img = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 255))

        # ── Líneas blancas contractoras (3 líneas con stagger) ──
        line_layer = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
        ld = ImageDraw.Draw(line_layer)
        line_y_start = icon_cy - icon_size // 2 - int(target_h * 0.06)
        line_gap = max(3, int(target_h * 0.014))
        for li, delay in enumerate([0.07, 0.12, 0.17]):
            t_l = t - delay
            if t_l < 0: continue
            p_l = t_l / duration
            if p_l > 1: continue

            if p_l <= 0.44:
                p_eased = _ease_out_expo(p_l / 0.44)
                cur_w = int(line_w_max * (1 - p_eased))
                opacity = 0.9
            else:
                cur_w = 0
                opacity = 0
            if cur_w > 2 and opacity > 0:
                lh = max(1, int(target_h * 0.0018))
                lx = (target_w - cur_w) // 2
                ly = line_y_start + li * line_gap
                a = int(opacity * 255)
                ld.rectangle((lx, ly, lx + cur_w, ly + lh), fill=(255, 255, 255, a))
        img = Image.alpha_composite(img, line_layer)

        # ── Glow blanco difuminado detrás del logo ──
        if p <= 0.18:
            scale_g = 0.5 + (4 - 0.5) * (p / 0.18); op_g = p / 0.18
        elif p <= 0.65:
            scale_g = 4; op_g = 1 - (1 - 0.4) * ((p - 0.18) / (0.65 - 0.18))
        elif p <= 0.90:
            scale_g = 4; op_g = 0.4 * (1 - (p - 0.65) / (0.90 - 0.65))
        else:
            scale_g = 4; op_g = 0
        if op_g > 0.01:
            glow_layer = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
            gd = ImageDraw.Draw(glow_layer)
            base_r = max(8, int(icon_size * 0.25))
            cur_r  = int(base_r * scale_g)
            a_g = int(op_g * 0.10 * 255)
            gd.ellipse((icon_cx - cur_r, icon_cy - cur_r,
                        icon_cx + cur_r, icon_cy + cur_r),
                       fill=(255, 255, 255, a_g))
            blur_r = max(8, int(target_w * 0.025))
            glow_layer = glow_layer.filter(ImageFilter.GaussianBlur(radius=blur_r))
            img = Image.alpha_composite(img, glow_layer)

        # ── Logo: círculo blanco + T negra con animación logoSting ──
        logo_scale = 1.0; logo_rot = 0; logo_op = 1.0; logo_show = True
        if p <= 0.13:
            ts = p / 0.13
            logo_scale = ts * 1.13
            logo_rot = -18 + (2 - (-18)) * ts
            logo_op = ts
        elif p <= 0.19:
            ts = (p - 0.13) / (0.19 - 0.13)
            logo_scale = 1.13 + (0.96 - 1.13) * ts
            logo_rot = 2 + (-0.5 - 2) * ts
        elif p <= 0.25:
            ts = (p - 0.19) / (0.25 - 0.19)
            logo_scale = 0.96 + (1.0 - 0.96) * ts
            logo_rot = -0.5 + (0 - (-0.5)) * ts
        elif p <= 0.72:
            pass
        elif p <= 0.88:
            ts = (p - 0.72) / (0.88 - 0.72)
            logo_scale = 1.0 + (0.93 - 1.0) * ts
            logo_op = 1 - ts
        else:
            logo_show = False

        if logo_show and logo_scale > 0.02 and logo_op > 0.02:
            logo_img = _render_outro_logo(icon_size, target_w, target_h,
                                          icon_cx, icon_cy,
                                          logo_scale, logo_rot, logo_op)
            img = Image.alpha_composite(img, logo_img)

        # ── Brand name "Tysha" (blanco) + "Clip" (45% blanco) ──
        if p <= 0.16:
            name_op = 0; name_dy = 10
        elif p <= 0.27:
            ts = (p - 0.16) / (0.27 - 0.16)
            name_op = ts; name_dy = int(10 * (1 - ts))
        elif p <= 0.70:
            name_op = 1; name_dy = 0
        elif p <= 0.88:
            ts = (p - 0.70) / (0.88 - 0.70)
            name_op = 1 - ts; name_dy = 0
        else:
            name_op = 0; name_dy = 0

        if name_op > 0.02:
            n_layer = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
            nd = ImageDraw.Draw(n_layer)
            tysha_w = nd.textlength("Tysha", font=f_name)
            clip_w  = nd.textlength("Clip",  font=f_name)
            total = tysha_w + clip_w
            tx = int((target_w - total) // 2)
            ty = name_y + name_dy
            a  = int(name_op * 255)
            nd.text((tx, ty), "Tysha", font=f_name, fill=(255, 255, 255, a))
            nd.text((int(tx + tysha_w), ty), "Clip", font=f_name,
                    fill=(255, 255, 255, int(a * 0.45)))
            img = Image.alpha_composite(img, n_layer)

        # ── Línea decorativa que se expande ──
        if p <= 0.19:
            deco_w = 0; deco_op = 0
        elif p <= 0.30:
            ts = (p - 0.19) / (0.30 - 0.19)
            deco_w = int(deco_w_max * ts); deco_op = ts
        elif p <= 0.70:
            deco_w = deco_w_max; deco_op = 1
        elif p <= 0.88:
            ts = (p - 0.70) / (0.88 - 0.70)
            deco_w = deco_w_max; deco_op = 1 - ts
        else:
            deco_w = deco_w_max; deco_op = 0
        if deco_w > 2 and deco_op > 0.02:
            dl = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
            dd = ImageDraw.Draw(dl)
            dx = (target_w - deco_w) // 2
            dh = max(1, int(target_h * 0.0010))
            a = int(deco_op * 0.18 * 255)
            dd.rectangle((dx, deco_y, dx + deco_w, deco_y + dh),
                         fill=(255, 255, 255, a))
            img = Image.alpha_composite(img, dl)

        # ── URL TyshaClip (con 0.08s de delay vs nombre) ──
        url_t = t - 0.08
        if url_t < 0:
            url_op = 0; url_dy = 10
        else:
            up = url_t / duration
            if up <= 0.16:
                url_op = 0; url_dy = 10
            elif up <= 0.27:
                ts = (up - 0.16) / (0.27 - 0.16)
                url_op = ts; url_dy = int(10 * (1 - ts))
            elif up <= 0.70:
                url_op = 1; url_dy = 0
            elif up <= 0.88:
                ts = (up - 0.70) / (0.88 - 0.70)
                url_op = 1 - ts; url_dy = 0
            else:
                url_op = 0; url_dy = 0

        if url_op > 0.02:
            ul = Image.new('RGBA', (target_w, target_h), (0, 0, 0, 0))
            ud = ImageDraw.Draw(ul)
            url_text = "T Y S H A C L I P . C O M"   # tracking ancho via espaciado
            uw = ud.textlength(url_text, font=f_url)
            ux = int((target_w - uw) // 2)
            uy = url_y + url_dy
            a = int(url_op * 0.32 * 255)
            ud.text((ux, uy), url_text, font=f_url, fill=(255, 255, 255, a))
            img = Image.alpha_composite(img, ul)

        # ── Fade a negro final ──
        if p > 0.70:
            tf = (p - 0.70) / (1 - 0.70)
            fade_a = int(min(1.0, tf) * 255)
            fl = Image.new('RGBA', (target_w, target_h), (0, 0, 0, fade_a))
            img = Image.alpha_composite(img, fl)

        img.convert('RGB').save(os.path.join(frame_dir, f"f_{i:04d}.png"))

    # ── Encode frames + audio → MP4 ──
    sound_path = os.path.join(carpeta_actual, "outro_sound.wav")
    cmd = [ffmpeg_exe, "-y",
           "-framerate", str(fps),
           "-i", os.path.join(frame_dir, "f_%04d.png")]
    if os.path.exists(sound_path):
        cmd += ["-i", sound_path]
    else:
        cmd += ["-f", "lavfi", "-i", f"anullsrc=r=44100:cl=stereo:d={duration}"]

    cmd += ["-map", "0:v", "-map", "1:a", "-t", str(duration), "-shortest"]

    cmd += build_encoder_params(VIDEO_ENCODER, calidad_crf, "ultrafast")

    cmd += ["-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "128k", "-ar", "44100",
            "-movflags", "+faststart", ruta_outro]

    try:
        resultado = run_ffmpeg(cmd, stderr=subprocess.PIPE,
                                   stdout=subprocess.DEVNULL, timeout=180)
    except Exception as e:
        print(f"⚠️ [OUTRO] subprocess falló: {e}")
        shutil.rmtree(frame_dir, ignore_errors=True)
        return None

    shutil.rmtree(frame_dir, ignore_errors=True)

    if resultado.returncode != 0 or not os.path.exists(ruta_outro):
        try: err = resultado.stderr.decode(errors='ignore')[-400:]
        except Exception: err = ""
        print(f"❌ [OUTRO] FFmpeg falló: {err}")
        return None

    if os.path.getsize(ruta_outro) < 5000:
        print(f"❌ [OUTRO] Archivo demasiado pequeño")
        return None

    print(f"✅ [OUTRO] Outro generado: {cache_name}")
    return ruta_outro


def concatenar_con_outro(ruta_clip, ruta_outro):
    """
    Concatena el clip principal + outro re-encodeando para máxima compatibilidad.
    Reemplaza el archivo original del clip con la versión con outro.
    """
    if not ruta_outro or not os.path.exists(ruta_outro) or not os.path.exists(ruta_clip):
        return ruta_clip

    ruta_con_outro = os.path.join(carpeta_cache, f"con_outro_{SID}.mp4")
    if os.path.exists(ruta_con_outro):
        try: os.remove(ruta_con_outro)
        except: pass

    # Usar concat filter (re-encode) en vez de concat demuxer (-c copy)
    # Más lento pero 100% compatible sin importar diferencias de codec
    cmd_concat = [
        ffmpeg_exe, "-y",
        "-i", ruta_clip,
        "-i", ruta_outro,
        "-filter_complex",
        "[0:v][0:a][1:v][1:a]concat=n=2:v=1:a=1[v][a]",
        "-map", "[v]", "-map", "[a]",
        "-pix_fmt", "yuv420p",
        "-c:a", "aac", "-b:a", "256k",
    ]

    cmd_concat.extend(build_encoder_params(VIDEO_ENCODER, 23, "ultrafast"))

    cmd_concat.extend(["-movflags", "+faststart", ruta_con_outro])

    print("🔗 [OUTRO] Concatenando outro al clip...")
    resultado = run_ffmpeg(cmd_concat, capture_output=True, text=True)

    if resultado.returncode != 0:
        print(f"⚠️ [OUTRO] Error concat: {resultado.stderr[-500:]}")
        return ruta_clip

    if os.path.exists(ruta_con_outro) and os.path.getsize(ruta_con_outro) > 10000:
        try:
            os.remove(ruta_clip)
            os.rename(ruta_con_outro, ruta_clip)
            print("✅ [OUTRO] Clip + outro listo")
            return ruta_clip
        except Exception as e:
            print(f"⚠️ [OUTRO] Error reemplazando: {e}")
            return ruta_con_outro
    else:
        print("⚠️ [OUTRO] Concat falló, devolviendo clip sin outro")
        try: os.remove(ruta_con_outro)
        except: pass
        return ruta_clip


def _obtener_watermark_video():
    """
    Genera (una sola vez, cacheada) un video WebM transparente con el ciclo de
    animación del watermark TyshaClip (17s). El video contiene SOLO el ciclo
    expand/collapse — el slide-in horizontal se aplica vía la expresión `x=`
    del filtro overlay para evitar que la entrada se repita en cada loop.

    Cache: carpeta_actual/tyshaclip_watermark_v2.webm (sobrevive a limpiar_cache).
    Retorna ruta del video o None si PIL/ffmpeg no pudieron generarlo.
    """
    cache_path = os.path.join(carpeta_actual, "tyshaclip_watermark_v2.webm")
    if os.path.exists(cache_path) and os.path.getsize(cache_path) > 5000:
        return cache_path

    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        print("⚠️ [WM_VIDEO] Pillow no disponible, omitiendo")
        return None

    # Resolver fuentes (con fallback Linux/Windows)
    bold_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/msttcorefonts/Arial_Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
    ]
    reg_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/msttcorefonts/Arial.ttf",
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/segoeui.ttf",
    ]
    bold_font_path = next((p for p in bold_paths if os.path.exists(p)), None)
    reg_font_path  = next((p for p in reg_paths  if os.path.exists(p)), None)
    if not bold_font_path or not reg_font_path:
        print("⚠️ [WM_VIDEO] Fuentes no encontradas, omitiendo")
        return None

    fps = 30
    duration_s = 17.0
    total_frames = int(fps * duration_s)

    # Canvas del badge (solo el área del badge, sin slide-in dentro del video)
    canvas_w, canvas_h = 240, 64
    pill_y_top = (canvas_h - 56) // 2
    pill_h = 56
    pill_w_e = 220   # expandido
    pill_w_c = 56    # colapsado (cuadrado, solo icono)
    icon_size = 44
    icon_pad = 6

    f_brand = ImageFont.truetype(bold_font_path, 18)
    f_url   = ImageFont.truetype(reg_font_path, 11)
    f_t     = ImageFont.truetype(bold_font_path, 28)

    frame_dir = os.path.join(carpeta_cache, "_wm_frames_tmp")
    if os.path.exists(frame_dir):
        shutil.rmtree(frame_dir, ignore_errors=True)
    os.makedirs(frame_dir, exist_ok=True)

    print(f"🎨 [WM_VIDEO] Generando {total_frames} frames del watermark animado...")

    for i in range(total_frames):
        t = i / fps  # 0 → 17

        # Estado del ciclo (sin slide-in: ese se aplica con overlay x=)
        if t < 3.0:
            pill_w, text_alpha = pill_w_e, 0.92
        elif t < 4.2:
            progress = (t - 3.0) / 1.2
            pill_w = int(pill_w_e - (pill_w_e - pill_w_c) * progress)
            text_alpha = 0.92 * (1.0 - progress)
        elif t < 13.0:
            pill_w, text_alpha = pill_w_c, 0.0
        elif t < 14.2:
            progress = (t - 13.0) / 1.2
            pill_w = int(pill_w_c + (pill_w_e - pill_w_c) * progress)
            text_alpha = 0.92 * progress
        else:
            pill_w, text_alpha = pill_w_e, 0.92

        img = Image.new('RGBA', (canvas_w, canvas_h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)

        # Píldora con esquinas redondas (radius = mitad del alto = pill capsule)
        radius = pill_h // 2
        draw.rounded_rectangle(
            (0, pill_y_top, pill_w - 1, pill_y_top + pill_h - 1),
            radius=radius, fill=(8, 8, 14, 184),
            outline=(124, 58, 237, 76), width=2
        )

        # Círculo del icono (T morado)
        ix = icon_pad
        iy = pill_y_top + (pill_h - icon_size) // 2
        draw.ellipse(
            (ix, iy, ix + icon_size, iy + icon_size),
            fill=(124, 58, 237, 235)
        )

        # Letra T centrada en el círculo
        try:
            tb = draw.textbbox((0, 0), "T", font=f_t)
            tw, th = tb[2] - tb[0], tb[3] - tb[1]
            tx = ix + (icon_size - tw) // 2 - tb[0]
            ty = iy + (icon_size - th) // 2 - tb[1] - 1
            draw.text((tx, ty), "T", font=f_t, fill=(255, 255, 255, 255))
        except Exception:
            pass

        # Texto + URL (solo cuando el pill está expandido lo suficiente)
        if text_alpha > 0.01 and pill_w > pill_w_c + 30:
            ta = max(0, min(255, int(text_alpha * 255)))
            ua = max(0, min(255, int(text_alpha * 102)))   # ~40% del principal
            tx_text = ix + icon_size + 8
            try:
                draw.text((tx_text, pill_y_top + 8),  "TyshaClip",
                          font=f_brand, fill=(255, 255, 255, ta))
                draw.text((tx_text, pill_y_top + 32), "TyshaClip",
                          font=f_url,   fill=(255, 255, 255, ua))
            except Exception:
                pass

        img.save(os.path.join(frame_dir, f"f_{i:04d}.png"))

    # Ensamblar frames → WebM con canal alpha (VP9 yuva420p)
    out_cmd = [
        ffmpeg_exe, "-y",
        "-framerate", str(fps),
        "-i", os.path.join(frame_dir, "f_%04d.png"),
        "-c:v", "libvpx-vp9",
        "-pix_fmt", "yuva420p",
        "-b:v", "0", "-crf", "30",
        "-deadline", "good", "-cpu-used", "4",
        "-auto-alt-ref", "0",
        cache_path
    ]
    try:
        result = run_ffmpeg(out_cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=120)
    except Exception as _e:
        print(f"⚠️ [WM_VIDEO] subprocess falló: {_e}")
        shutil.rmtree(frame_dir, ignore_errors=True)
        return None

    shutil.rmtree(frame_dir, ignore_errors=True)

    if result.returncode != 0 or not os.path.exists(cache_path):
        try:
            _err = result.stderr.decode(errors='ignore')[:400]
        except Exception:
            _err = "(no stderr)"
        print(f"⚠️ [WM_VIDEO] FFmpeg falló: {_err}")
        return None

    print(f"✅ [WM_VIDEO] Watermark video generado: {cache_path}")
    return cache_path


def procesar_clip_final(ruta_video_origen, start, end, nombre_salida, con_subs, estilo_elegido, modo_diseno, formato_red_social, traducir, highlight_hex="#FACC15", calidad_crf=23, preset_velocidad="ultrafast", titulo_superior="", usar_titulo_superior=False, idioma_iso="es", c_box="#000000", c_txt="#FFFFFF", font_sub=None, tamano_sub="Normal", sin_caja=False, cam_zona=None):
    ruta_video_origen = os.path.abspath(ruta_video_origen)
    # ✅ Archivos con SID = sin colisiones entre usuarios simultáneos
    temp_pre_cut   = os.path.join(carpeta_cache, f"pre_cut_{SID}.mp4")
    video_cortado  = os.path.join(carpeta_cache, f"cut_{SID}.mp4")
    ruta_salida_final = os.path.join(carpeta_salida, f"{datetime.now():%Y%m%d_%H%M%S}_{SID}_{os.path.basename(nombre_salida)}")

    # Límite de duración de clip por seguridad
    if (end - start) > MAX_DURACION_CLIP_SEG:
        end = start + MAX_DURACION_CLIP_SEG

    if "_CUT_" not in ruta_video_origen:
        if os.path.exists(temp_pre_cut):
            try: os.remove(temp_pre_cut)
            except: pass
        run_ffmpeg([ffmpeg_exe, "-y", "-ss", str(start), "-to", str(end), "-i", ruta_video_origen, "-c", "copy", "-avoid_negative_ts", "1", temp_pre_cut])
        if os.path.exists(temp_pre_cut):
            ruta_video_origen = temp_pre_cut
            duracion = end - start  # ✅ calcular ANTES de resetear start
            start = 0
            end = duracion
    else:
        duracion = end - start
        start = 0
        end = duracion
    
    if os.path.exists(video_cortado): 
        try: os.remove(video_cortado)
        except: pass
    if os.path.exists(ruta_salida_final): 
        try: os.remove(ruta_salida_final)
        except: pass

    filtros = []
    es_vertical = False
    ass_highlight_color = hex_to_ass_color(highlight_hex)

    # ── GAMING: 9:16 forzado + cámara estática (excepto en layouts PiP/Gamer) ──
    # En gameplays el movimiento de cámara molesta la acción del juego, así que
    # saltamos MediaPipe y fijamos el crop al centro. EXCEPCIÓN: si el layout es
    # PiP o Gamer, sí necesitamos detectar la cara del streamer para aislarla
    # como overlay encima del gameplay — ahí el tracking sigue activo.
    _cat_actual_render = st.session_state.get('categoria_actual', '') or ''
    _es_gaming_render = "Gaming" in _cat_actual_render
    _layout_usa_facecam = bool(modo_diseno) and ("PiP" in modo_diseno or "Gamer" in modo_diseno)
    if _es_gaming_render:
        if "9:16" not in formato_red_social:
            print(f"🎮 [GAMING] Formato '{formato_red_social}' → forzado a 9:16")
            formato_red_social = "9:16"

    # 🚀 Solo correr MediaPipe si el diseño realmente usa la posición de la cara
    MODOS_SIN_CARA = ["Podcast Split", "Podcast Blur", "Vertical Pro", "Horizontal"]
    necesita_cara = not any(m in modo_diseno for m in MODOS_SIN_CARA)
    # Gaming: solo desactivar tracking cuando el layout NO necesita facecam.
    # En PiP/Gamer dejamos el tracking porque ahí sí hay que recortar la cara real.
    if _es_gaming_render and not _layout_usa_facecam:
        necesita_cara = False
    tracking_kf = None  # keyframes de tracking dinámico
    if necesita_cara:
        pos_x_rel, pos_y_rel, w_rel, h_rel = obtener_datos_cara(ruta_video_origen, start, end, cam_zona=cam_zona)
        # Tracking dinámico solo para modos Vertical (donde más se nota el crop fijo).
        # En Gaming + Vertical NO queremos tracking — la acción tiene que quedar fija.
        if (
            "Vertical" in modo_diseno
            and "Pro" not in modo_diseno
            and "Blur" not in modo_diseno
            and not _es_gaming_render
        ):
            try:
                tracking_kf = obtener_tracking_cara(ruta_video_origen, start, end, cam_zona=cam_zona)
            except Exception as _te:
                print(f"⚠️ Tracking falló, usando crop fijo: {_te}")
    else:
        # Gaming sin facecam: centro horizontal y vertical (HUD/acción al medio).
        # Otros modos sin cara: centro horizontal, ligeramente arriba (talking heads).
        if _es_gaming_render:
            pos_x_rel, pos_y_rel, w_rel, h_rel = 0.5, 0.5, 0.2, 0.2
        else:
            pos_x_rel, pos_y_rel, w_rel, h_rel = 0.5, 0.3, 0.2, 0.2

    # 🔴 OpenCV: LECTURA MATEMÁTICA EXACTA DE LA RESOLUCIÓN 🔴
    try:
        cap = cv2.VideoCapture(ruta_video_origen)
        iw = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        ih = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        cap.release()
        if iw == 0 or ih == 0: iw, ih = 1920, 1080
    except:
        iw, ih = 1920, 1080

    # --- MATEMÁTICA DE DISEÑOS (SIEMPRE BASADO EN 1080x1920 INICIAL SI ES VERTICAL) ---
    if "PiP (Face Overlay)" in modo_diseno:
        mask_w, mask_h = 512, 637
        content_w, content_h = 500, 625
        target_aspect = content_w / content_h
        face_w_px, face_h_px = w_rel * iw, h_rel * ih

        # Zoom ajustado: la cara debe llenar ~60-70% del ancho de la cajita
        # padding_factor bajo = más zoom (cara más grande en la caja)
        padding_factor = 1.6
        crop_w = face_w_px * padding_factor
        crop_h = crop_w / target_aspect
        if crop_h < face_h_px * padding_factor:
            crop_h = face_h_px * padding_factor
            crop_w = crop_h * target_aspect

        # Límite mínimo: nunca crop menor a content_w/content_h (evita upscale borroso)
        if crop_w < content_w: crop_w = content_w; crop_h = crop_w / target_aspect
        if crop_h < content_h: crop_h = content_h; crop_w = crop_h * target_aspect
        # Nunca exceder el frame
        if crop_h > ih: crop_h = ih; crop_w = crop_h * target_aspect
        if crop_w > iw: crop_w = iw; crop_h = crop_w / target_aspect

        crop_w, crop_h = int(max(1, crop_w)), int(max(1, crop_h))
        # Centrar el crop en la cara detectada (desplazar Y ligeramente arriba para encuadre natural)
        crop_x = int(max(0, min(iw - crop_w, (pos_x_rel * iw) - (crop_w / 2))))
        crop_y = int(max(0, min(ih - crop_h, (pos_y_rel * ih) - (crop_h * 0.4))))

        ruta_mask_1 = os.path.join(carpeta_cache, f"mask1_{SID}.png")
        crear_mascara_redondeada(mask_w, mask_h, 30, ruta_mask_1)
        ruta_mask_ffmpeg_1 = ruta_mask_1.replace("\\", "/").replace(":", "\\:")

        bg_filter = "crop=ih*(9/16):ih:(iw/2)-(ih*(9/16)/2):0,scale=1080:1920:flags=lanczos"
        crop_filter = f"crop={crop_w}:{crop_h}:{crop_x}:{crop_y}"
        scale_content = f"scale={content_w}:{content_h}:flags=lanczos"
        thick_border = f"pad={mask_w}:{mask_h}:6:6:white"
        face_filter_chain = f"{crop_filter},{scale_content},{thick_border},format=rgba"

        filtros.append(f"movie='{ruta_mask_ffmpeg_1}'[mask];[0:v]split=2[bg_in][face_in];[bg_in]{bg_filter}[bg];[face_in]{face_filter_chain}[face_pad];[face_pad][mask]alphamerge[face];[bg][face]overlay=W-w-30:30")
        es_vertical = True

    elif "🕹️ PiP (Esquinas + Blur)" in modo_diseno:
        mask_w, mask_h = 450, 562
        target_aspect = mask_w / mask_h
        face_w_px, face_h_px = w_rel * iw, h_rel * ih

        # Zoom ajustado: la cara debe llenar bien la cajita
        padding_factor = 1.6
        crop_w = face_w_px * padding_factor
        crop_h = crop_w / target_aspect
        if crop_h < face_h_px * padding_factor:
            crop_h = face_h_px * padding_factor
            crop_w = crop_h * target_aspect

        # Límite mínimo para evitar upscale borroso
        if crop_w < mask_w: crop_w = mask_w; crop_h = crop_w / target_aspect
        if crop_h < mask_h: crop_h = mask_h; crop_w = crop_h * target_aspect
        if crop_h > ih: crop_h = ih; crop_w = crop_h * target_aspect
        if crop_w > iw: crop_w = iw; crop_h = crop_w / target_aspect

        crop_w, crop_h = int(max(1, crop_w)), int(max(1, crop_h))
        crop_x = int(max(0, min(iw - crop_w, (pos_x_rel * iw) - (crop_w / 2))))
        crop_y = int(max(0, min(ih - crop_h, (pos_y_rel * ih) - (crop_h * 0.4))))

        ruta_mask_2 = os.path.join(carpeta_cache, f"mask2_{SID}.png")
        crear_mascara_redondeada(mask_w, mask_h, 45, ruta_mask_2)
        ruta_mask_ffmpeg_2 = ruta_mask_2.replace("\\", "/").replace(":", "\\:")

        bg_filter = "scale=360:640:force_original_aspect_ratio=increase,crop=360:640,boxblur=10:5,scale=1080:1920:flags=lanczos"
        game_filter = "scale=1350:-1:flags=lanczos,crop=1080:ih:(1350-1080)/2:0"
        crop_filter = f"crop={crop_w}:{crop_h}:{crop_x}:{crop_y}"
        scale_content = f"scale={mask_w}:{mask_h}:flags=lanczos"
        face_filter_chain = f"{crop_filter},{scale_content},format=rgba"

        # 3 capas: blur → juego centrado → cara centrada arriba
        filtros.append(f"movie='{ruta_mask_ffmpeg_2}'[mask];[0:v]split=3[bg_in][game_in][face_in];[bg_in]{bg_filter}[bg];[game_in]{game_filter}[game];[face_in]{face_filter_chain}[face_pad];[face_pad][mask]alphamerge[face_rounded];[bg][game]overlay=0:(H-h)/2[bg_game];[bg_game][face_rounded]overlay=(W-w)/2:120")
        es_vertical = True
        
    elif "Gamer" in modo_diseno:
        target_aspect = 9 / 8
        face_w_px, face_h_px = w_rel * iw, h_rel * ih
        zoom_factor = 2.3 

        if (face_w_px / face_h_px) > target_aspect: crop_w = min(iw, face_w_px * zoom_factor); crop_h = crop_w / target_aspect
        else: crop_h = min(ih, face_h_px * zoom_factor); crop_w = crop_h * target_aspect
        if crop_h > ih: crop_h = ih; crop_w = crop_h * target_aspect
        if crop_w > iw: crop_w = iw; crop_h = crop_w / target_aspect

        crop_w, crop_h = min(iw, max(1, crop_w)), min(ih, max(1, crop_h))
        crop_x = max(0, min(iw - crop_w, int((pos_x_rel * iw) - (crop_w / 2))))
        crop_y = max(0, min(ih - crop_h, int((pos_y_rel * ih) - (crop_h / 2))))

        crop_top_filter = f"crop={int(crop_w)}:{int(crop_h)}:{int(crop_x)}:{int(crop_y)}"
        game_w, game_h, game_x, game_y = min(iw, ih * target_aspect), ih, (iw - min(iw, ih * target_aspect)) / 2, 0
        crop_bot_filter = f"crop={int(game_w)}:{int(game_h)}:{int(game_x)}:{int(game_y)}"
        filtros.append(f"[0:v]split=2[v1][v2];[v1]{crop_top_filter},scale=1080:960:flags=lanczos[top];[v2]{crop_bot_filter},scale=1080:960:flags=lanczos[bottom];[top][bottom]vstack")
        es_vertical = True
        
    elif "Podcast Split" in modo_diseno:
        # 🎙️ MODO INTELIGENTE: analiza el audio estéreo para saber quién habla
        # Si el audio es estéreo → zoom dinámico a quien habla
        # Si es mono → split fijo clásico (sin costo extra)
        _timeline_podcast = None
        if os.path.exists(ruta_video_origen):
            try:
                _audio_stereo = os.path.join(carpeta_cache, f"stereo_check_{SID}.wav")
                run_ffmpeg([
                    ffmpeg_exe, "-y", "-ss", str(start), "-to", str(end),
                    "-i", ruta_video_origen, "-vn",
                    "-acodec", "pcm_s16le", "-ar", "16000", "-ac", "2",  # ← 2 canales
                    _audio_stereo
                ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if os.path.exists(_audio_stereo):
                    _dur_clip = end - start
                    _timeline_podcast = analizar_timeline_podcast(_audio_stereo, _dur_clip)
                    try: os.remove(_audio_stereo)
                    except: pass
            except: pass

        if _timeline_podcast:
            # Audio estéreo detectado → modo inteligente con zoom dinámico
            print(f"🎙️ Podcast Split INTELIGENTE: {len(_timeline_podcast)} segmentos detectados")
            _filtro_inteligente, _valido = construir_filtro_podcast_inteligente(_timeline_podcast, iw, ih)
            if _valido:
                filtros.append(_filtro_inteligente)
                es_vertical = True
            else:
                # Fallback split fijo — split primero para evitar [0:v] doble
                filtros.append("[0:v]split=2[_sp1][_sp2];[_sp1]crop=iw/2:ih:0:0,scale=1080:960:flags=lanczos[_top];[_sp2]crop=iw/2:ih:iw/2:0,scale=1080:960:flags=lanczos[_bot];[_top][_bot]vstack")
                es_vertical = True
        else:
            # Audio mono o análisis fallido → split fijo clásico (sin overhead)
            print("🎙️ Podcast Split clásico (audio mono o análisis no disponible)")
            filtros.append("[0:v]split=2[_sp1][_sp2];[_sp1]crop=iw/2:ih:0:0,scale=1080:960:flags=lanczos[_top];[_sp2]crop=iw/2:ih:iw/2:0,scale=1080:960:flags=lanczos[_bot];[_top][_bot]vstack")
            es_vertical = True
        
    elif "Podcast Blur" in modo_diseno:
        filtros.append("split[a][b];[a]scale=1080:1920:force_original_aspect_ratio=increase:flags=lanczos,crop=1080:1920,boxblur=40[bg];[b]scale=1080:-1:flags=lanczos[fg];[bg][fg]overlay=(W-w)/2:(H-h)/2")
        es_vertical = True
        
    elif "Vertical Pro (Bordes Negros)" in modo_diseno:
        filtros.append("scale=1460:-1:flags=lanczos,crop=1080:ih:(iw-1080)/2:0,pad=1080:1920:0:(oh-ih)/2:black")
        es_vertical = True
        
    elif "Vertical" in modo_diseno:
        # Crop horizontal centrado en la cara (9:16 del ancho)
        crop_w = int(min(iw, ih * (9/16)))
        
        if tracking_kf:
            # 🎯 TRACKING DINÁMICO: crop X sigue la cara con interpolación suave
            crop_x_expr = generar_crop_tracking_expr(tracking_kf, iw, ih, crop_w)
            filtros.append(f"crop={crop_w}:ih:'{crop_x_expr}':0,scale=1080:1920:flags=lanczos")
            print(f"🎯 Vertical con tracking dinámico ({len(tracking_kf)} keyframes)")
        else:
            # Crop fijo (cara estática o tracking no disponible)
            crop_x = int(max(0, min(iw - crop_w, (iw * pos_x_rel) - (crop_w / 2))))
            filtros.append(f"crop={crop_w}:ih:{crop_x}:0,scale=1080:1920:flags=lanczos")
        es_vertical = True

    # 🔴 MAGIA DEL FORMATO SOCIAL Y PROPORCIÓN PERFECTA 🔴
    target_w, target_h = 1080, 1920
    if "1:1" in formato_red_social: target_w, target_h = 1080, 1080
    elif "4:5" in formato_red_social: target_w, target_h = 1080, 1350
    elif "16:9" in formato_red_social: target_w, target_h = 1920, 1080

    is_base_vertical = es_vertical or (modo_diseno and ("Gamer" in modo_diseno or "PiP" in modo_diseno))

    if is_base_vertical:
        # Si el diseño ya es 1080x1920, cortamos/pad para encajar en el formato deseado
        if "1:1" in formato_red_social:
            filtros[0] += ",crop=1080:1080:0:(1920-1080)/2"
        elif "4:5" in formato_red_social:
            filtros[0] += ",crop=1080:1350:0:(1920-1350)/2"
        elif "16:9" in formato_red_social:
            filtros[0] += ",scale=-1:1080,pad=1920:1080:(1920-iw)/2:0:color=black"
    else:
        # Modo Horizontal original -> Lo obligamos a encajar en el formato elegido
        formato_filter = f"scale={target_w}:{target_h}:force_original_aspect_ratio=decrease,pad={target_w}:{target_h}:(ow-iw)/2:(oh-ih)/2:color=black"
        if filtros:
            filtros[0] += f",{formato_filter}"
        else:
            filtros.append(formato_filter)

    # 🔴 ARREGLO DE VIDEO "ESTRECHO" (PIXELES CUADRADOS OBLIGATORIOS) 🔴
    if filtros:
        filtros[0] += ",setsar=1"
    else:
        filtros.append("setsar=1")

    # --- NUEVOS ESTILOS DE SUBTÍTULOS (ESTÉTICA VIDEO) ---
    margin_v = 350 
    alignment = 2 
    border_style = 1  
    outline_width_ass = 0 
    font_size = 78   # base TikTok — se ajusta por estilo y por selector de tamaño
    font_name = "The Bold Font"  # se sobreescribe abajo tras definir _font_sub_final
    shadow_ass = 0
    
    # Ajuste de margen V dinámico según el formato (para que no se corten abajo)
    if "1:1" in formato_red_social: margin_v = 150
    elif "4:5" in formato_red_social: margin_v = 200

    # ── Mapa de tipografías UI → nombre exacto para libass/ffmpeg ─────────────
    # libass en Windows busca el nombre del FAMILY de la fuente instalada.
    # Si la fuente no está instalada, cae silenciosamente a Arial.
    # "The Bold Font" y "Minecraft" deben estar instaladas (.ttf en C:\Windows\Fonts)
    FONT_LIBASS_MAP = {
        "The Bold Font":    "The Bold Font",   # instalar TheBoldFont.ttf
        "Montserrat Black": "Montserrat",       # el peso Black viene con Bold=-1 en el ASS
        "Roboto Bold":      "Roboto",           # disponible si el usuario instaló Roboto
        "Minecraft":        "Minecraft",        # instalar Minecraftia.ttf
        "Impact":           "Impact",           # ✅ siempre en Windows
        "Arial Black":      "Arial Black",      # ✅ siempre en Windows
    }

    # ── Helper: hex CSS → ASS color ────────────────────────────────────────
    def _css_to_ass(h):
        h = h.lstrip('#')
        if len(h) == 3: h = h[0]*2+h[1]*2+h[2]*2
        return f"&H00{h[4:6]}{h[2:4]}{h[0:2]}"

    # ── Colores del usuario (o defaults del estilo) ──────────────────────
    _def = {
        "Normal (Caja)":  {"box": "#FACC15", "txt": "#FFFFFF", "font": "The Bold Font"},
        "🎵 TikTok":      {"box": "#000000", "txt": "#FFFFFF", "font": "The Bold Font"},
        "🖤 Clean Box":   {"box": "#000000", "txt": "#FFFFFF", "font": "The Bold Font"},
        "🔥 Hormozi":     {"box": "#1a1a1a", "txt": "#f59e0b", "font": "The Bold Font"},
        "⚡ Flash Ultra": {"box": "#7c3aed", "txt": "#FFFFFF", "font": "Montserrat Black"},
        "💄 Beauty Box":  {"box": "#fce7f3", "txt": "#9d174d", "font": "Montserrat Black"},
        "🎤 Karaoke Pro": {"box": "#1e3a5f", "txt": "#67e8f9", "font": "The Bold Font"},
        "🎬 Cine":        {"box": "#111111", "txt": "#FFFFFF", "font": "Roboto Bold"},
        "🟫 Minecraft":   {"box": "#5c4033", "txt": "#8bc34a", "font": "Minecraft"},
    }
    _estilo_key = next((k for k in _def if k in estilo_elegido), "🎵 TikTok")
    _d = _def[_estilo_key]
    # Usar colores del usuario si fueron pasados, si no usar defaults del estilo
    # Usar siempre los colores pasados por el usuario (ya tienen el default del estilo)
    # El color_picker en la UI se inicializa con el default correcto por estilo,
    # así que c_box y c_txt siempre reflejan la elección real del usuario.
    _c_box = c_box if c_box else _d["box"]
    _c_txt = c_txt if c_txt else _d["txt"]
    _font_sub_final = font_sub if font_sub else _d["font"]
    # Traducir al nombre exacto que libass/ffmpeg buscará en el sistema
    font_name_libass = FONT_LIBASS_MAP.get(_font_sub_final, _font_sub_final)

    primary_color_ass = _css_to_ass(_c_txt)
    back_color_ass    = _css_to_ass(_c_box)
    outline_color_ass = _css_to_ass(_c_box)

    if "Normal (Caja)" in estilo_elegido:
        font_name = font_name_libass
        border_style = 3
        font_size = 72
        outline_width_ass = 12

    elif "🖤 Clean Box" in estilo_elegido:
        font_name = font_name_libass
        font_size = 78
        border_style = 3
        outline_width_ass = 12
        # Caja negra semi-transparente (70% opacidad) → alpha 4D = ~30% transparente
        back_color_ass = "&H4D000000"

    elif "🔥 Hormozi" in estilo_elegido:
        font_name = font_name_libass
        font_size = 85
        border_style = 3
        outline_width_ass = 10
        outline_color_ass = primary_color_ass  # borde mismo color que texto

    elif "⚡ Flash Ultra" in estilo_elegido:
        font_size = 95
        font_name = font_name_libass
        border_style = 3
        outline_width_ass = 10

    elif "💄 Beauty Box" in estilo_elegido:
        font_size = 76
        font_name = font_name_libass
        border_style = 3
        outline_width_ass = 10

    elif "🎤 Karaoke Pro" in estilo_elegido:
        font_size = 82
        font_name = font_name_libass
        border_style = 3
        outline_width_ass = 10

    elif "🎬 Cine" in estilo_elegido:
        font_size = 58
        font_name = font_name_libass
        border_style = 1
        outline_width_ass = 2.0
        outline_color_ass = "&H00555555"
        shadow_ass = 2

    elif "🟫 Minecraft" in estilo_elegido:
        font_size = 72
        font_name = font_name_libass
        border_style = 3
        outline_width_ass = 8
        outline_color_ass = primary_color_ass  # borde = color texto
        shadow_ass = 0

    else:
        # 🎵 TikTok
        font_name = font_name_libass
        font_size = 78
        border_style = 3
        outline_width_ass = 10
        outline_color_ass = "&H00333333"
    
    # ── Multiplicador de tamaño elegido por el usuario ──────────────────────
    _mult_tamano = {"Pequeño": 0.78, "Normal": 1.0, "Grande": 1.28}.get(tamano_sub, 1.0)
    font_size = int(font_size * _mult_tamano)

    # ── Sin caja: forzar texto con outline/sombra sin fondo ──────────────────
    if sin_caja and border_style == 3:
        border_style = 1          # outline ASS en lugar de caja opaca
        outline_width_ass = 3.0   # borde delgado alrededor del texto
        shadow_ass = 1

    if "Gamer" in modo_diseno or "🕹️ PiP" in modo_diseno:
        font_size = int(font_size * 0.7) 
        if "16:9" not in formato_red_social: margin_v = 50 
    elif is_base_vertical: pass 
    else: font_size = int(font_size * 0.7); margin_v = 100

    ruta_ass = os.path.join(carpeta_cache, "temp.ass")
    ruta_ass_ffmpeg = ruta_ass.replace("\\", "/").replace(":", "\\:")

    if usar_titulo_superior and titulo_superior and len(titulo_superior) > 3:
        raw_title = titulo_superior.replace(":", r"\:")
        clean_title = re.sub(r'[\x00-\x1f\x7f]', '', raw_title) 
        clean_title = re.sub(r'[\"\'“”‘’]', '', clean_title).strip()
        wm_title_bg = "drawbox=x=0:y=0:w=iw:h=280:color=white:t=fill"
        title_filters = [wm_title_bg]

        if len(clean_title) > 20: 
            words = clean_title.split()
            mid = len(words) // 2
            line1 = " ".join(words[:mid])
            line2 = " ".join(words[mid:])
            title_filters.append(f"drawtext=text='{line1}':font='Arial Black':text_align=C:fontcolor=black:fontsize=55:x=(w-text_w)/2:y=60")
            title_filters.append(f"drawtext=text='{line2}':font='Arial Black':text_align=C:fontcolor=black:fontsize=55:x=(w-text_w)/2:y=140")
        else:
            title_filters.append(f"drawtext=text='{clean_title}':font='Arial Black':text_align=C:fontcolor=black:fontsize=55:x=(w-text_w)/2:y=(280-text_h)/2")
        
        full_title_filter = ",".join(title_filters)
        if filtros: filtros[0] += f",{full_title_filter}"
        else: filtros.append(full_title_filter)

    if con_subs:
        if filtros: filtros[0] += f",subtitles='{ruta_ass_ffmpeg}'"
        else: filtros.append(f"subtitles='{ruta_ass_ffmpeg}'")

    # ── WATERMARK: video WebM con alpha como segundo input + overlay ──────
    # The local edition exports without watermarks.
    #
    # ESTRATEGIA:
    #   - Video WebM transparente pre-renderizado (17s, generado una sola vez,
    #     cacheado en disco) con el ciclo de expand/collapse del badge.
    #     ✓ Esquinas redondas reales, ✓ círculo T real, ✓ texto bonito con
    #     antialiasing, ✓ animación suave (no saltos como con drawbox).
    #   - El watermark se carga como SEGUNDO INPUT (-stream_loop -1 -i),
    #     no via filtro `movie=`. Esto evita problemas de escape con paths
    #     Windows que contienen `:` (drive letter).
    #   - Slide-in horizontal aplicado vía la expresión `x=` del overlay.
    #     El slide ocurre UNA SOLA VEZ al inicio del clip; el loop del input
    #     deja el badge fijo en x=14 después del slide.
    #   - Fallback: si PIL/ffmpeg no pudo generar el video, cae a un drawtext
    #     simple para no romper el render.
    _wm_overlay_extra = None
    _wm_input_for_cmd = None  # ruta del WebM si vamos a usar overlay video
    pass  # All features are free in the local edition.

    cmd_cut = [ffmpeg_exe, "-y", "-ss", str(start), "-to", str(end), "-i", ruta_video_origen]
    # Watermark video como segundo input con stream loop infinito (Free users)
    if _wm_input_for_cmd:
        cmd_cut.extend(["-stream_loop", "-1", "-i", _wm_input_for_cmd])
    if _wm_overlay_extra:
        # Watermark imagen: combinar filtro principal + overlay en un solo filter_complex
        if filtros:
            # Insertar [in] al inicio del filtro principal y [out] al final, luego encadenar overlay
            _fc_main = filtros[0]
            # Si el filtro ya usa labels de input (como PiP, Podcast) no se puede añadir [in] simple
            # Usamos split + overlay encadenado
            _fc_combined = f"{_fc_main}[_wm_vid];{_wm_overlay_extra.replace('[in]', '[_wm_vid]')}"
        else:
            # Sin filtro de video: aplicar solo el overlay de watermark
            _fc_combined = f"[0:v]{_wm_overlay_extra}"
        cmd_cut.extend(["-filter_complex", _fc_combined, "-map", "[out]", "-map", "0:a?"])
    elif filtros:
        cmd_cut.extend(["-filter_complex" if is_base_vertical else "-vf", filtros[0]])
    
    # 🚀 ENCODER DINÁMICO: GPU (NVENC/AMF) local, libx264 por CPU
    encoder_params = build_encoder_params(VIDEO_ENCODER, calidad_crf, preset_velocidad)

    cmd_cut.extend(["-threads", str(CPU_THREADS)] + encoder_params + ["-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "256k", "-movflags", "+faststart", video_cortado])
    
    if con_subs:
        temp_audio_clip = os.path.join(carpeta_cache, f"clip_audio_{SID}.wav")
        print("🗣️ [WHISPER LOCAL] Transcribiendo subtítulos...")
        # 🎯 SYNC FIX: usar SEEK PRECISO (-ss DESPUÉS de -i) para que el audio
        # transcrito corresponda exactamente al mismo punto que el video renderizado.
        # Con -ss antes de -i, ffmpeg busca al keyframe más cercano y puede haber
        # un desfase de 50-300ms entre el audio de Whisper y el video final.
        run_ffmpeg([ffmpeg_exe, "-y", "-i", ruta_video_origen, "-ss", str(start), "-to", str(end), "-threads", str(CPU_THREADS), "-vn", "-ac", "1", "-ar", "16000", "-af", "aresample=async=1", temp_audio_clip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        if not os.path.isfile(temp_audio_clip):
            raise RuntimeError("No se pudo extraer audio para los subtítulos.")
        if os.path.exists(temp_audio_clip):
            task = "translate" if traducir else "transcribe"
            segs = transcribir_audio_local(temp_audio_clip, language=idioma_iso, word_timestamps=True, task=task)

            # 🎯 SYNC FIX (2/2): Whisper reporta los tiempos de inicio de palabra
            # típicamente 80-200ms TARDE respecto al audio real. Compensamos con un
            # adelanto global. Además rellenamos huecos cortos entre palabras para
            # que los subtítulos no parpadeen entre palabras rápidas consecutivas.
            _SYNC_OFFSET   = 0.12   # 120 ms hacia adelante (compensa lag de Whisper)
            _MAX_FILL_GAP  = 0.25   # rellena huecos de hasta 250 ms entre palabras

            _all_words = [w for s in segs if getattr(s, "words", None) for w in s.words]
            for _i in range(len(_all_words) - 1):
                try:
                    _gap = _all_words[_i + 1].start - _all_words[_i].end
                    if 0 < _gap < _MAX_FILL_GAP:
                        _all_words[_i].end = _all_words[_i + 1].start
                except Exception:
                    pass  # objetos inmutables: ignorar y seguir

            def _ass_t(sec):
                return formato_tiempo_ass(max(0.0, sec - _SYNC_OFFSET))
            
            with open(ruta_ass, "w", encoding="utf-8") as f:
                res_w, res_h = (1920, 1080) if "16:9" in formato_red_social else (1080, 1920 if "9:16" in formato_red_social else (1080 if "1:1" in formato_red_social else 1350))
                
                # Para Karaoke: SecondaryColour = color base (antes del fill), Primary = color highlight (cantado)
                if "🎤 Karaoke Pro" in estilo_elegido:
                    _karaoke_secondary = _css_to_ass(_c_txt)   # texto sin cantar (blanco/base)
                    _karaoke_primary   = _css_to_ass(highlight_hex)  # texto ya cantado (highlight color)
                    _sec_colour = _karaoke_secondary
                    _pri_colour = _karaoke_primary
                else:
                    _sec_colour = "&H000000FF"
                    _pri_colour = primary_color_ass

                f.write(f"[Script Info]\nScriptType: v4.00+\nPlayResX: {res_w}\nPlayResY: {res_h}\n\n[V4+ Styles]\nFormat: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\nStyle: Viral,{font_name},{font_size},{_pri_colour},{_sec_colour},{outline_color_ass},{back_color_ass},-1,0,0,0,100,100,0,0,{border_style},{outline_width_ass},{shadow_ass},{alignment},10,10,{margin_v},1\n\n[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n") 
                highlight_clr = r"{\c" + ass_highlight_color + r"}" 
                white_clr = r"{\c&HFFFFFF&}" 

                if "Normal (Caja)" in estilo_elegido:
                    for s in segs:
                        if s.words:
                            for w in s.words:
                                f.write(f"Dialogue: 0,{_ass_t(w.start)},{_ass_t(w.end)},Viral,,0,0,0,,{w.word.strip().upper()}\n")

                elif "🖤 Clean Box" in estilo_elegido:
                    # 3 palabras por chunk, última palabra highlighted en amarillo
                    for s in segs:
                        if s.words:
                            for i in range(0, len(s.words), 3):
                                chunk = s.words[i:i + 3]
                                if chunk:
                                    partes = []
                                    for j, w in enumerate(chunk):
                                        txt_w = w.word.strip().upper()
                                        if j == len(chunk) - 1:
                                            partes.append(f"{highlight_clr}{txt_w}{white_clr}")
                                        else:
                                            partes.append(txt_w)
                                    f.write(f"Dialogue: 0,{_ass_t(chunk[0].start)},{_ass_t(chunk[-1].end)},Viral,,0,0,0,,{' '.join(partes)}\n")

                elif "⚡ Flash Ultra" in estilo_elegido or "💄 Beauty Box" in estilo_elegido:
                    for s in segs:
                        if s.words:
                            for i in range(0, len(s.words), 2):
                                chunk = s.words[i:i + 2]
                                if chunk:
                                    txt = " ".join([w.word.strip().upper() for w in chunk])
                                    if txt:
                                        if "Flash Ultra" in estilo_elegido and i % 4 == 0: txt = f"{highlight_clr}{txt}"
                                        f.write(f"Dialogue: 0,{_ass_t(chunk[0].start)},{_ass_t(chunk[-1].end)},Viral,,0,0,0,,{txt}\n")

                elif "🎤 Karaoke Pro" in estilo_elegido:
                    # Highlight por palabra con glow real en libass:
                    # {\blur12} = Gaussian blur → resplandor visible alrededor de la palabra activa
                    # {\blur0}  = sin glow en las demás palabras
                    # {\c...}   = color highlight o gris apagado
                    # {\r}      = reset al estilo base después de cada palabra
                    _hi_tag  = r"{\blur12\c" + _css_to_ass(highlight_hex) + r"}"  # glow + color
                    _dim_tag = r"{\blur0\c&H666666&}"   # sin glow, gris oscuro
                    _rst_tag = r"{\r}"                   # reset al estilo base

                    for s in segs:
                        if s.words:
                            for i in range(0, len(s.words), 3):
                                chunk = s.words[i:i + 3]
                                if not chunk: continue
                                palabras = [w.word.strip().upper() for w in chunk]

                                for j, wobj in enumerate(chunk):
                                    t_ini = wobj.start
                                    t_fin = chunk[j+1].start if j < len(chunk)-1 else wobj.end
                                    if t_fin <= t_ini: t_fin = t_ini + 0.3
                                    partes = []
                                    for k, pal in enumerate(palabras):
                                        tag = _hi_tag if k == j else _dim_tag
                                        partes.append(f"{tag}{pal}{_rst_tag}")
                                    f.write(f"Dialogue: 0,{_ass_t(t_ini)},{_ass_t(t_fin)},Viral,,0,0,0,,{' '.join(partes)}\n")
                else:
                    for s in segs:
                        if s.words:
                            words = s.words
                            for i in range(0, len(words), 3):
                                chunk = words[i:i + 3]
                                if chunk:
                                    f.write(f"Dialogue: 0,{_ass_t(chunk[0].start)},{_ass_t(chunk[-1].end)},Viral,,0,0,0,,{' '.join([w.word.strip().upper() for w in chunk])}\n")

        print("✂️ [FFMPEG] Renderizando video final...")
        run_ffmpeg(cmd_cut)
        try: os.remove(temp_audio_clip)
        except: pass
    else:
        print("✂️ [FFMPEG] Renderizando video final (Sin subs)...")
        run_ffmpeg(cmd_cut)

    if os.path.exists(video_cortado):
        try:
            if os.path.exists(ruta_salida_final): os.remove(ruta_salida_final)
            os.rename(video_cortado, ruta_salida_final)
            print(f"✅ [LISTO] Video guardado en: {ruta_salida_final}")
            return ruta_salida_final
        except Exception as e:
            print(f"⚠️ Rename falló ({e}), intentando copiar...")
            try:
                shutil.copy2(video_cortado, ruta_salida_final)
                os.remove(video_cortado)
                return ruta_salida_final
            except Exception:
                print(f"⚠️ Copy también falló, devolviendo video_cortado directamente")
                return video_cortado
    else:
        print(f"❌ video_cortado no existe: {video_cortado}")
    return None

def analizar_audio(url, saltar_intro, categoria_elegida, texto_busqueda="", start_lim=0, end_lim=None, idioma_iso="es", idioma_nombre="Español", pista_audio_id=None):
    # 🔒 SEGURIDAD: Validar URL
    url_limpia, es_valida, msg_error = validar_url(url)
    if not es_valida:
        log_seguridad("ANALISIS_BLOQUEADO", f"{msg_error} | URL: {url[:80]}")
        st.error(f"🔒 {msg_error}")
        return [], []
    url = url_limpia
    
    # 🔒 SEGURIDAD: Sanitizar texto de búsqueda (prevenir inyección en prompts)
    if texto_busqueda:
        texto_busqueda = re.sub(r'[<>{}\[\]\\]', '', texto_busqueda)[:200]
    
    # Resolver URLs compartidas (Facebook share/v/ etc)
    if "share/" in url:
        url = resolver_url_compartida(url)
    
    progress_bar = st.progress(0)
    status_text = st.empty()
    st.caption(t('ai_processing'))

    # ─────────────────────────────────────────────────────────────────
    # PASO 1: UNA SOLA DESCARGA (video worst) — sirve para audio Y previews
    # ─────────────────────────────────────────────────────────────────
    status_text.markdown(animacion_texto(t('status_downloading')), unsafe_allow_html=True)
    progress_bar.progress(8)

    video_title = "Video Viral (Sin Título)"

    # Detectar plataforma siempre (se usa también al final para preview local)
    es_youtube = not os.path.exists(url) and ("youtube.com" in url or "youtu.be" in url)
    es_twitch  = not os.path.exists(url) and "twitch.tv" in url

    if os.path.exists(url):
        # Archivo local: lo usamos directamente como fuente
        temp_video_for_preview = os.path.abspath(url)
        video_title = os.path.splitext(os.path.basename(url))[0].replace("_", " ").replace("-", " ")
    else:
        # ── DESCARGA SIMPLE: igual que la versión que funciona rápido ──
        # descargar_inteligente ya maneja todo: yt-dlp download + ffmpeg corte local
        temp_video_for_preview = None
        
        # Obtener título rápido (sin descargar nada)
        try:
            _es_yt_title = "youtube.com" in url or "youtu.be" in url
            with yt_dlp.YoutubeDL({'quiet': True, 'ignoreerrors': True, **YTDLP_JS, **(_YTDLP_PO_TOKEN_OPTS if _es_yt_title else {}), **(_cookie_options() if _es_yt_title else {})}) as ydl:
                info = ydl.extract_info(url, download=False)
                if info: video_title = info.get('title', video_title)
        except: pass

        if es_youtube or es_twitch:
            # YouTube/Twitch: descargar video en calidad minima para previews locales
            preview_path_base = os.path.join(carpeta_cache, f"preview_src_{SID}")
            for f in glob.glob(preview_path_base + ".*"):
                try: os.remove(f)
                except: pass
            # Si hay pista de audio específica, usar video+audio separados para respetar idioma
            if pista_audio_id:
                fmt_yt = f'worstvideo[ext=mp4]+{pista_audio_id}/worstvideo+{pista_audio_id}/worst[ext=mp4]/worst'
            else:
                fmt_yt = 'worst[ext=mp4]/worst[vcodec!=none]/best[height<=360][ext=mp4]/best[height<=360]'
            opts_preview = {
                'force_ipv4': True, 'ffmpeg_location': carpeta_actual,
                'quiet': False, 'no_warnings': False,
                'ignoreerrors': True,
                'format': fmt_yt,
                'outtmpl': preview_path_base + ".%(ext)s",
                'merge_output_format': 'mp4',
                **YTDLP_JS,
                **_YTDLP_PO_TOKEN_OPTS,   # 🔑 PO Token para YouTube preview
            }
            # Preferencia de idioma para audio (evita descargar idioma incorrecto)
            if not pista_audio_id:
                _idioma_pref_prev = st.session_state.get('idioma_iso_global', idioma_iso)
                opts_preview['format_sort'] = [f'lang:{_idioma_pref_prev}']
            if start_lim is not None and end_lim is not None:
                opts_preview['download_ranges'] = download_range_func(None, [(start_lim, end_lim)])
                opts_preview['force_keyframes_at_cuts'] = True
            try:
                with yt_dlp.YoutubeDL(opts_preview) as ydl:
                    ydl.download([url])
                bajados_yt = glob.glob(preview_path_base + ".*")
                if bajados_yt and os.path.getsize(bajados_yt[0]) > 5000:
                    temp_video_for_preview = bajados_yt[0]
                    print(f"OK Video preview descargado: {bajados_yt[0]}")
                else:
                    audio_path_dl = descargar_inteligente(url, solo_audio=True, start=start_lim, end=end_lim, pista_audio_id=pista_audio_id)
                    if audio_path_dl and os.path.exists(audio_path_dl):
                        temp_video_for_preview = audio_path_dl
            except Exception as e:
                print(f"Video preview fallo ({e}), descargando solo audio...")
                audio_path_dl = descargar_inteligente(url, solo_audio=True, start=start_lim, end=end_lim, pista_audio_id=pista_audio_id)
                if audio_path_dl and os.path.exists(audio_path_dl):
                    temp_video_for_preview = audio_path_dl
        else:
            # TikTok, Facebook, Instagram, etc. — descargamos video pequeño
            preview_path_base = os.path.join(carpeta_cache, f"preview_src_{SID}")
            for f in glob.glob(preview_path_base + ".*"):
                try: os.remove(f)
                except: pass
            fmt = 'worst[ext=mp4]/worst/best[height<=360]/best'
            opts_video = {
                'force_ipv4': True, 'ffmpeg_location': carpeta_actual,
                'quiet': False, 'no_warnings': False,
                'ignoreerrors': False,
                'format': fmt,
                'outtmpl': preview_path_base + ".%(ext)s",
                'merge_output_format': 'mp4',
                **YTDLP_JS
            }
            # NO usar download_ranges para Facebook/TikTok — no lo soportan bien
            # Descarga completa (worst quality = pequeño) y luego corta local
            try:
                with yt_dlp.YoutubeDL(opts_video) as ydl:
                    ydl.download([url])
                bajados = glob.glob(preview_path_base + ".*")
                if bajados:
                    temp_video_for_preview = bajados[0]
            except Exception as e:
                print(f"❌ Error descarga video: {e}")
                # Fallback: intentar solo audio
                try:
                    audio_fb = descargar_inteligente(url, solo_audio=True, start=start_lim, end=end_lim, pista_audio_id=pista_audio_id)
                    if audio_fb and os.path.exists(audio_fb):
                        temp_video_for_preview = audio_fb
                except: pass

    if not temp_video_for_preview or not os.path.exists(temp_video_for_preview):
        status_text.error("❌ Error en descarga. Revisa la terminal para ver el error exacto. Posibles causas: video privado, región bloqueada, o URL incorrecta.")
        progress_bar.empty(); status_text.empty()
        return [], []

    # ── Límite de duración máxima para proteger el servidor ──
    if end_lim is None:
        dur_check = obtener_duracion(url)
        if dur_check > MAX_DURACION_VIDEO_MIN * 60:
            status_text.error(f"⚠️ Video demasiado largo. Máximo {MAX_DURACION_VIDEO_MIN} minutos. Usa el rango de tiempo para seleccionar una sección.")
            progress_bar.empty(); status_text.empty()
            return [], []

    # ─────────────────────────────────────────────────────────────────
    # PASO 2: Extraer audio del video ya descargado (local, ~2-3s)
    # ─────────────────────────────────────────────────────────────────
    status_text.markdown(animacion_texto(t('status_extracting')), unsafe_allow_html=True)
    progress_bar.progress(20)

    audio_path = os.path.join(carpeta_cache, f"analisis_{SID}.wav")
    cmd_audio = [ffmpeg_exe, "-y"]
    if start_lim and start_lim > 0:
        cmd_audio += ["-ss", str(float(start_lim))]
    cmd_audio += ["-i", temp_video_for_preview, "-threads", str(CPU_THREADS), "-vn"]
    if end_lim is not None:
        dur_lim = float(end_lim) - float(start_lim or 0)
        cmd_audio += ["-t", str(dur_lim)]
    cmd_audio += ["-acodec", "pcm_s16le", "-ar", "16000", "-ac", "1", audio_path]
    run_ffmpeg(cmd_audio, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    if not os.path.exists(audio_path):
        status_text.error("❌ Error extrayendo audio")
        progress_bar.empty(); status_text.empty()
        return [], []

    try:
        # ✅ Para RMS/energía 8kHz es suficiente — 2x menos RAM y 2x más rápido
        # Para Whisper cargamos segmentos individuales a 16kHz desde el archivo
        sr_rms = 8000
        y, sr = librosa.load(audio_path, sr=sr_rms)
        duration_total = librosa.get_duration(y=y, sr=sr)
        print(f"✅ Audio cargado: {duration_total/60:.1f} min, {len(y)/1e6:.1f}M muestras")
    except Exception as e:
        status_text.error(f"❌ Error audio: {e}")
        progress_bar.empty(); status_text.empty()
        return [], []

    # ─────────────────────────────────────────────────────────────────
    # PASO 3: RMS primero — encontrar candidatos SIN Whisper
    # ─────────────────────────────────────────────────────────────────
    status_text.markdown(animacion_texto("📊 Calculando curva de viralidad (RMS)..."), unsafe_allow_html=True)
    progress_bar.progress(35)

    # Clips finales — cantidad generosa para que el usuario escoja los mejores
    if duration_total < 60*13:   cant = 8
    elif duration_total <= 60*30: cant = 12
    elif duration_total <= 60*60: cant = 16
    else: cant = 20  # podcast largo → 20 clips para máximo valor

    hop_length, frame_length = 512, 2048
    rms = librosa.feature.rms(y=y, frame_length=frame_length, hop_length=hop_length)[0]
    frames_per_sec = sr / hop_length
    window_size    = int(5 * frames_per_sec)
    rms_smooth     = np.convolve(rms, np.ones(window_size)/window_size, mode='same')
    times          = librosa.frames_to_time(np.arange(len(rms)), sr=sr, hop_length=hop_length)

    # 🎮 GAMING: combinar RMS con varianza local (detecta clutches y reacciones bruscas)
    if categoria_elegida == "Gaming 🎮":
        ventana_var = int(2 * frames_per_sec)
        varianza_local = np.array([
            np.var(rms[max(0, i - ventana_var):i + ventana_var])
            for i in range(len(rms))
        ])
        v_max = varianza_local.max()
        if v_max > 0:
            varianza_norm = varianza_local / v_max
            rms_smooth = rms_smooth * 0.5 + varianza_norm * 0.5

    # 🎵 MÚSICA: amplificar picos absolutos de energía (drops, coros)
    elif categoria_elegida == "Música 🎵":
        rms_smooth = np.power(rms_smooth, 0.7)  # comprimir rango → más picos compiten

    # ⚽ DEPORTES: combinar RMS con varianza local (igual que Gaming — reacciones bruscas)
    elif categoria_elegida == "Deportes ⚽":
        ventana_var = int(2 * frames_per_sec)
        varianza_local = np.array([
            np.var(rms[max(0, i - ventana_var):i + ventana_var])
            for i in range(len(rms))
        ])
        v_max = varianza_local.max()
        if v_max > 0:
            varianza_norm = varianza_local / v_max
            rms_smooth = rms_smooth * 0.6 + varianza_norm * 0.4

    if saltar_intro:
        frames_to_skip = int(180 * frames_per_sec)
        if frames_to_skip < len(rms_smooth): rms_smooth[:frames_to_skip] = 0

    energy_data_for_plot  = rms_smooth[::10].tolist()
    min_distance_frames   = int(50 * frames_per_sec)
    # ── Duración de clip por categoría (Tarea 5: variable según contenido) ──
    # Gaming/Deportes/Música: clips cortos y punchy. Storytelling/Podcast: respiran más.
    # _snap_a_oracion + _detectar_punchline_end después afinan el corte final.
    _DURACION_POR_CATEGORIA = {
        "Gaming 🎮":                    50,
        "Deportes ⚽":                  50,
        "Música 🎵":                    50,
        "Podcast 🎙️":                   55,
        "Storytelling / Negocios 📈":   55,
        "Educativo 📚":                 52,
        "Entretenimiento 🍿":           50,
        "Vlog 🎥":                      50,
        "Beauty / Lifestyle 💄":        50,
        "Cocina / Tutorial 🍳":         50,
    }
    segment_duration = _DURACION_POR_CATEGORIA.get(categoria_elegida, 50)
    print(f"[CLIP_DUR] categoria={categoria_elegida} → duración inicial={segment_duration}s")
    c = 0
    candidatos_pos = []  # solo guardamos posiciones por ahora, sin Whisper

    progress_bar.progress(45)
    status_text.markdown(animacion_texto("🔍 Detectando picos virales..."), unsafe_allow_html=True)

    rms_work = rms_smooth.copy()
    # Buscar cant+6 candidatos (buffer para filtrar los malos sin excederse)
    while len(candidatos_pos) < cant + 6 and c < cant * 3:
        c += 1
        idx_max = np.argmax(rms_work)
        if rms_work[idx_max] < 0.005: break

        center_time = times[idx_max]
        # Hook-first: el peak (climax) cae al ~65% del clip → 35s de setup + 20s de pago.
        # Esta estructura "setup → punchline" engancha mejor que "climax + explicación".
        c_start_rel = max(0, center_time - (segment_duration * 0.65))
        c_end_rel   = min(duration_total, c_start_rel + segment_duration)

        candidatos_pos.append({
            'c_start_rel': c_start_rel,
            'c_end_rel':   c_end_rel,
            'idx_max':     idx_max,
            'rms_val':     rms_smooth[idx_max],
        })

        start_frame = max(0, idx_max - min_distance_frames)
        end_frame   = min(len(rms_work), idx_max + min_distance_frames)
        rms_work[start_frame:end_frame] = 0

    # ─────────────────────────────────────────────────────────────────
    # PASO 4: WHISPER solo sobre los N segmentos candidatos (no el video entero)
    # Para 23 min: antes = 3 min. Ahora = 12 × 55s = ~40-60s 🚀
    # ─────────────────────────────────────────────────────────────────
    progress_bar.progress(55)
    status_text.markdown(animacion_texto(f"🧠 Transcribiendo {len(candidatos_pos)} momentos clave..."), unsafe_allow_html=True)

    # ✅ FASE 1 — Transcribimos el clip completo (55s) + buffer para snap a oraciones.
    # FASE 2 — Subtítulos precisos: se generan en procesar_clip_final cuando el usuario exporta.
    # 60s cubre el clip + ~5s de margen para detectar el final de la última oración.
    WHISPER_CONTEXT_S = 60

    def transcribir_segmento(c_start, c_end):
        """Fase 1: transcribe el segmento con Whisper local para scoring, snap a oraciones y títulos Ollama."""
        try:
            dur_transcribir = min(WHISPER_CONTEXT_S, float(c_end - c_start))
            # Exportar chunk a archivo temporal WAV para Whisper local
            _chunk_path = os.path.join(carpeta_cache, f"chunk_seg_{c_start:.0f}_{SID}.wav")
            run_ffmpeg([
                ffmpeg_exe, "-y", "-i", audio_path,
                "-ss", str(float(c_start)), "-t", str(dur_transcribir),
                "-ar", "16000", "-ac", "1", "-acodec", "pcm_s16le",
                _chunk_path
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            if not os.path.exists(_chunk_path) or os.path.getsize(_chunk_path) < 1600:
                raise RuntimeError("No se pudo extraer el audio del segmento.")
            
            segs_gen = transcribir_audio_local(_chunk_path, language=idioma_iso, word_timestamps=False)
            
            try: os.remove(_chunk_path)
            except: pass
            
            return segs_gen
        except Exception as exc:
            raise RuntimeError(f"No se pudo transcribir el segmento: {exc}") from exc

    # Búsqueda específica por palabra clave — solo si fue pedida
    candidatos = []
    if texto_busqueda and len(texto_busqueda) > 2:
        status_text.markdown(animacion_texto(f"🔍 Buscando: '{texto_busqueda}'..."), unsafe_allow_html=True)
        # Para búsqueda de palabra: transcribir todo el audio con Whisper local
        try:
            segs_full = transcribir_audio_local(audio_path, language=idioma_iso, word_timestamps=False)
            hit_time = None
            for s in segs_full:
                if texto_busqueda.lower() in s.text.lower():
                    hit_time = s.start; break
            if hit_time is not None:
                c_start_rel = max(0, hit_time - 5)
                c_end_rel   = min(duration_total, c_start_rel + segment_duration)
                segs_ctx    = transcribir_segmento(c_start_rel, c_end_rel)
                ctx_texto   = " ".join(s.text for s in segs_ctx).strip()
                candidatos.append({
                    'start': int(c_start_rel + start_lim), 'end': int(c_end_rel + start_lim),
                    'context': ctx_texto or "Momento solicitado encontrado.",
                    'score': 999, 'is_custom': True, 'video_title': video_title
                })
        except Exception as exc:
            raise RuntimeError(f"No se pudo buscar en la transcripción: {exc}") from exc

    # ── PRE-FILTRO RMS: eliminar candidatos débiles antes de gastar Whisper ──
    # Solo transcribir los que superen el 40% del pico máximo
    if candidatos_pos:
        rms_max = max(p['rms_val'] for p in candidatos_pos)
        umbral_rms = rms_max * 0.40
        candidatos_pos_filtrados = [p for p in candidatos_pos if p['rms_val'] >= umbral_rms]
        # Mantener al menos cant candidatos aunque no pasen el umbral
        if len(candidatos_pos_filtrados) < cant:
            candidatos_pos_filtrados = candidatos_pos[:cant]
        print(f"🔍 Candidatos: {len(candidatos_pos)} total → {len(candidatos_pos_filtrados)} tras filtro RMS")
    else:
        candidatos_pos_filtrados = candidatos_pos

    # Transcribir SOLO los segmentos candidatos filtrados — EN PARALELO (ThreadPoolExecutor)
    # Cada candidato es independiente: una llamada a Whisper local + scoring local.
    # Precomputamos lo thread-unsafe (st.session_state) antes de lanzar threads.
    progress_bar.progress(65)

    # ── Pre-cómputo (thread-unsafe: lee st.session_state) ─────────────
    from datetime import datetime, timezone
    _full_quality_scoring = True
    _custom_start = candidatos[0]['start'] if (candidatos and candidatos[0].get('is_custom')) else None

    # Pre-fetch cliente Ollama para Tarea 6 (boundary editor)
    # If Ollama is unavailable, local sentence boundaries remain available.
    _bound_gpt_client = None
    _bound_gpt_model = None
    if _full_quality_scoring:
        try:
            _bound_gpt_client = get_chat_client()
            _bound_gpt_model = OLLAMA_MODEL
        except Exception as _eg4:
            print(f"[OLLAMA BOUND] No se pudo crear cliente: {_eg4}")

    def _refinar_boundaries_gpt4o(segs, c_start_orig, c_end_orig, gpt_client, gpt_model):
        """
        Tarea 6: Ollama como editor de boundaries. Recibe los segments de Whisper
        con timestamps relativos al chunk y devuelve start/end óptimos donde la idea
        queda completa y enganchadora.
        Devuelve (new_start_abs, new_end_abs) o None si falla / queda fuera de rango.
        """
        if not segs or gpt_client is None or not gpt_model:
            return None
        try:
            segs_payload = []
            for s in segs[:30]:  # limitar a 30 segments para acotar tokens
                _t = float(s.start) if s.start is not None else 0.0
                segs_payload.append({"t": round(_t, 1), "text": str(s.text).strip()[:120]})

            chunk_origin = float(c_start_orig)
            clip_dur_orig = float(c_end_orig - c_start_orig)

            system_prompt = (
                "Eres editor de clips virales para TikTok/Reels. Tu unico trabajo es elegir "
                "los segundos exactos donde un clip empieza y termina, basandote en la transcripcion.\n"
                "REGLAS:\n"
                "1. El clip DEBE empezar en una idea u oracion completa (NO a mitad de frase)\n"
                "2. El clip DEBE terminar despues de un punchline, conclusion o respuesta - "
                "nunca cortado a la mitad\n"
                "3. Duracion objetivo: 45-60 segundos. IDEAL: 48-55 segundos. "
                "NUNCA menos de 45 ni mas de 60. Si la idea termina antes, extiende hasta el siguiente "
                "remate u oracion completa para llegar a 45+ segundos.\n"
                "4. Prioriza enganchar al espectador en los primeros 3 segundos\n"
                "5. Si hay pregunta + respuesta, ambas deben estar dentro\n"
                "Responde SOLO JSON valido: {\"start\": float_segundos, \"end\": float_segundos}"
            )
            user_prompt = (
                f"Clip original: {clip_dur_orig:.0f}s. "
                f"Transcripcion (timestamps en segundos relativos al inicio del chunk):\n"
                f"{json.dumps(segs_payload, ensure_ascii=False)}\n\n"
                f"Devuelve start y end optimos."
            )

            response = gpt_client.chat.completions.create(
                model=gpt_model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.2,
                max_tokens=80,
                response_format={"type": "json_object"},
            )
            result = json.loads(response.choices[0].message.content)
            new_start_rel = float(result.get("start", 0))
            new_end_rel = float(result.get("end", clip_dur_orig))

            # Validaciones de seguridad: clip entre 45 y 60 segundos
            new_dur = new_end_rel - new_start_rel
            if new_start_rel < 0 or new_end_rel > clip_dur_orig + 5:
                return None
            # Si GPT propuso menos de 45s, extender hasta llegar a 45 (sin pasar el chunk)
            if new_dur < 45:
                _extra_needed = 45 - new_dur
                new_end_rel = min(clip_dur_orig, new_end_rel + _extra_needed)
                new_dur = new_end_rel - new_start_rel
                # Si aun asi no llega (chunk muy corto), descartamos
                if new_dur < 45:
                    return None
            # Si GPT propuso mas de 60s, recortamos al final
            if new_dur > 60:
                new_end_rel = new_start_rel + 60
                new_dur = 60
            print(f"[OLLAMA BOUND] {clip_dur_orig:.0f}s -> {new_dur:.0f}s ({new_start_rel:.1f} -> {new_end_rel:.1f})")
            return (chunk_origin + new_start_rel, chunk_origin + new_end_rel)
        except Exception as _eb:
            print(f"[OLLAMA BOUND] Error: {_eb}")
            return None

    def _detectar_punchline_end(idx_peak, c_start_orig, c_end_orig):
        """
        Busca un silencio significativo después del peak (≥1.0s de RMS bajo) para
        terminar el clip de forma natural — patrón típico de viral: "punchline + beat de silencio".
        Devuelve el tiempo absoluto (segundos en el audio) donde cortar, o None si no encuentra.
        """
        try:
            # Empezar a buscar al menos 4s después del peak (dejamos respirar el chiste/idea)
            search_start = idx_peak + int(4.0 * frames_per_sec)
            # No pasarse del fin del clip original (con margen de 1s)
            search_end_time = c_end_orig + 1.0
            search_end_frame = min(int(search_end_time * frames_per_sec), len(rms_smooth) - 1)

            if search_start >= search_end_frame:
                return None

            # Umbral de silencio: 18% del max global (más estricto que 15% para evitar falsos positivos)
            silence_threshold = float(rms_smooth.max()) * 0.18
            silence_min_frames = int(1.0 * frames_per_sec)  # silencio ≥ 1.0s

            in_silence = False
            silence_start_frame = 0
            for i in range(search_start, search_end_frame):
                if rms_smooth[i] < silence_threshold:
                    if not in_silence:
                        in_silence = True
                        silence_start_frame = i
                    elif i - silence_start_frame >= silence_min_frames:
                        # Encontramos un silencio largo — cortamos al inicio del silencio + 0.4s aire
                        cut_frame = silence_start_frame + int(0.4 * frames_per_sec)
                        cut_time = cut_frame / frames_per_sec
                        return float(cut_time)
                else:
                    in_silence = False
            return None
        except Exception:
            return None

    def _snap_a_oracion(segs, c_start_orig, c_end_orig):
        """
        Ajusta start/end del clip a límites de oración usando los segmentos de Whisper.
        Los segs de Whisper tienen .start/.end RELATIVOS al chunk (offset 0 = c_start_orig original).

        Filosofía:
        - START: si el primer segmento empieza > 0.4s después del inicio del chunk, el chunk
          arrancó en silencio o mid-word. Saltamos al inicio del primer segmento.
        - END: buscamos el último segmento que termine ANTES o cerca de c_end_orig.
          Tolerancia de +1.5s para no truncar una oración que se pasa apenas del límite.
        - Pisos de seguridad: el clip nunca queda menor a 45s ni mayor a 60s.
        """
        if not segs:
            return c_start_orig, c_end_orig

        chunk_origin = c_start_orig
        clip_dur = c_end_orig - c_start_orig
        target_end_rel = clip_dur  # fin original relativo al chunk

        # Snap START
        first_start_rel = float(segs[0].start) if segs[0].start is not None else 0.0
        if first_start_rel > 0.4:
            # El chunk arrancó en silencio o mid-word — saltar al inicio de la oración
            new_start = chunk_origin + max(0, first_start_rel - 0.15)  # 150ms aire antes
        else:
            new_start = c_start_orig

        # Snap END: si el clip va a quedar < 45s con el último seg dentro del target,
        # extendemos buscando el siguiente seg disponible para llegar a ≥45s sin cortar oración.
        TOLERANCIA = 1.5
        last_seg_end_rel = None
        for s in segs:
            seg_end = float(s.end) if s.end is not None else 0.0
            if seg_end <= target_end_rel + TOLERANCIA:
                last_seg_end_rel = seg_end
            else:
                break

        if last_seg_end_rel is None:
            new_end = c_end_orig
        else:
            new_end = chunk_origin + last_seg_end_rel + 0.25  # 250ms cola para respirar

        # Si quedó muy corto, intentar extender al siguiente segmento que cierre oración
        nueva_dur = new_end - new_start
        if nueva_dur < 45:
            min_end_rel = (new_start - chunk_origin) + 45
            for s in segs:
                seg_end = float(s.end) if s.end is not None else 0.0
                if seg_end >= min_end_rel and seg_end <= clip_dur + 5:
                    new_end = chunk_origin + seg_end + 0.25
                    break
            nueva_dur = new_end - new_start

        # Pisos de seguridad finales: clip entre 45s y 60s
        if nueva_dur < 45:
            new_end = new_start + 45
        elif nueva_dur > 60:
            new_end = new_start + 60

        return new_start, new_end

    def _procesar_candidato(pos):
        c_start_rel = pos['c_start_rel']
        c_end_rel   = pos['c_end_rel']
        idx_max     = pos['idx_max']

        # Overlap check con clip custom (precomputado)
        if _custom_start is not None and abs((c_start_rel + start_lim) - _custom_start) < 30:
            return None

        if _full_quality_scoring:
            segs_seg       = transcribir_segmento(c_start_rel, c_end_rel)
            contexto_texto = " ".join(s.text for s in segs_seg).strip()
            _c_start_orig = c_start_rel
            _c_end_orig   = c_end_rel

            # ── Refinamiento de boundaries (Tareas 3 + 4 + 6) ──
            # Prioridad: Ollama boundary editor > snap_a_oracion + punchline
            _gpt_bounds = _refinar_boundaries_gpt4o(
                segs_seg, _c_start_orig, _c_end_orig,
                _bound_gpt_client, _bound_gpt_model,
            )
            if _gpt_bounds is not None:
                c_start_rel, c_end_rel = _gpt_bounds
            else:
                # Fallback: snap a oración + punchline silence detection
                c_start_rel, c_end_rel = _snap_a_oracion(segs_seg, _c_start_orig, _c_end_orig)
                _punch_end = _detectar_punchline_end(idx_max, c_start_rel, _c_end_orig)
                if _punch_end is not None and (c_start_rel + 45) <= _punch_end <= (_c_end_orig + 1.5):
                    c_end_rel = _punch_end
        else:
            segs_seg       = []
            contexto_texto = ""
        txt_low = contexto_texto.lower()

        # ── Pesos audio/texto por categoría ───────────────
        _PESOS_CATEGORIA = {
            "Gaming 🎮":                    (0.70, 0.30),
            "Deportes ⚽":                  (0.70, 0.30),
            "Música 🎵":                    (0.80, 0.20),
            "Podcast 🎙️":                  (0.35, 0.65),
            "Storytelling / Negocios 📈":   (0.35, 0.65),
            "Educativo 📚":                 (0.45, 0.55),
            "Entretenimiento 🍿":           (0.55, 0.45),
            "Vlog 🎥":                      (0.50, 0.50),
            "Beauty / Lifestyle 💄":        (0.50, 0.50),
            "Cocina / Tutorial 🍳":         (0.50, 0.50),
        }
        # Category-specific audio/text weights.
        if _full_quality_scoring:
            audio_pct, texto_pct = _PESOS_CATEGORIA.get(categoria_elegida, (0.55, 0.45))
        else:
            audio_pct, texto_pct = 1.0, 0.0

        # ── SCORE AUDIO (0-100) ───────────────────────────────────────
        score_audio = pos['rms_val'] * 100

        # Contraste silencio→explosión
        ventana_antes = int(3 * frames_per_sec)
        rms_antes     = np.mean(rms[max(0, idx_max - ventana_antes):idx_max]) if idx_max > 0 else 0
        contraste     = rms_smooth[idx_max] / (rms_antes + 1e-6)
        if contraste > 4.0:   score_audio += 40
        elif contraste > 2.5: score_audio += 20

        # ── SCORE TEXTO (0-100) ───────────────────────────────────────
        score_texto = 0

        # Densidad de palabras
        palabras_x_seg = len(contexto_texto.split()) / max(1, c_end_rel - c_start_rel)
        if palabras_x_seg > 4.0:   score_texto += 30
        elif palabras_x_seg > 2.8: score_texto += 15

        # Hooks por categoría
        HOOKS_POR_CATEGORIA = {
            "Gaming 🎮": ['clutch','gg','no way','lets go','vamos','bro','roba','mató',
                          'ganamos','perdemos','headshot','nooo','woooo','increíble','brutal',
                          'pro','fail','locura','imposible','tremendo','crazy','insane'],
            "Podcast 🎙️": ['secreto','nunca','verdad','reveló','confesó','sabías','resulta',
                           'porqué','razón','descubrí','error','traición','mintió','engañó',
                           'millones','fortuna','perdió','fracasó','pelea','ruptura'],
            "Educativo 📚": ['clave','truco','aprende','fácil','rápido','secreto','método',
                             'funciona','técnica','estrategia','error','paso','solución',
                             'gratis','automático','cómo','porqué','resultado'],
            "Entretenimiento 🍿": ['jaja','(risas)','no puede ser','en serio','increíble','brutal',
                                   'locura','wow','dios','mentira','exagerado','dramático',
                                   'viral','impactante','sorpresa','reacción'],
            "Storytelling / Negocios 📈": ['millón','millones','billón','empresa','startup','fracasó',
                                           'vendió','compró','demandó','quebró','perdió','ganó',
                                           'fundó','creció','error','crisis','decisión','cambió','secreto'],
            "Vlog 🎥": ['nunca pensé','no lo esperaba','me pasó','primera vez','fue horrible','fue increíble',
                        'no puedo creer','sorpresa','descubrí','te cuento','historia real','dia más',
                        'cambió mi vida','honestamente','lo confieso','fail','reacción','espontáneo'],
            "Música 🎵": ['drop','coro','letra','remix','cover','en vivo','concierto','viral','nueva canción',
                          'increíble','voz','talento','épico','emocionante','goosebumps','poderoso',
                          'no esperaba','momento','mejor parte','impresionante'],
            "Deportes ⚽": ['gol','golazo','atajada','jugada','falla','penalti','celebración','récord',
                            'increíble','imposible','campeón','victoria','derrota','lesión','hat trick',
                            'remontada','último minuto','épico','histórico','brutal'],
            "Beauty / Lifestyle 💄": ['transformación','antes y después','truco','secreto','favorito','reseña',
                                       'funciona','no esperaba','cambió','rutina','producto','increíble',
                                       'viral','barato','accesible','tip','hack','revelación','wow','dupes'],
            "Cocina / Tutorial 🍳": ['receta','truco','fácil','rápido','secreto','chef','resultado','queda',
                                      'paso a paso','nunca falla','sorprendente','increíble','no sabía',
                                      'tip','ingrediente','delicioso','viral','casero','impresionante'],
        }
        hooks   = HOOKS_POR_CATEGORIA.get(categoria_elegida, HOOKS_POR_CATEGORIA["Entretenimiento 🍿"])
        n_hooks = sum(1 for h in hooks if h in txt_low)
        if n_hooks >= 2: score_texto += 45
        elif n_hooks == 1: score_texto += 25

        numeros_grandes = re.findall(r'\d{4,}', contexto_texto)
        if numeros_grandes: score_texto += 15

        # Pregunta al inicio
        if segs_seg:
            inicio = segs_seg[0].text.strip()
            if inicio.startswith('¿') or inicio.endswith('?'): score_texto += 35
        if '?' in contexto_texto: score_texto += 10
        if '!' in contexto_texto: score_texto += 5

        # ── SCORE FINAL ponderado ─────────────────────────────────────
        puntaje = (audio_pct * score_audio) + (texto_pct * score_texto)
        print(f"[SCORE] clip {int(c_start_rel)}s audio={score_audio:.1f}×{audio_pct} texto={score_texto:.1f}×{texto_pct} final={puntaje:.1f}")

        return {
            'start': int(c_start_rel + start_lim), 'end': int(c_end_rel + start_lim),
            'context': contexto_texto or "Sonido ambiente / Música",
            'score': puntaje, 'is_custom': False, 'video_title': video_title
        }

    # ── Ejecutar todos los candidatos en paralelo ──
    # Sequential local inference avoids oversubscribing RAM and CPU.
    with ThreadPoolExecutor(max_workers=1) as _executor:
        _resultados_candidatos = list(_executor.map(_procesar_candidato, candidatos_pos_filtrados))
    for _r in _resultados_candidatos:
        if _r is not None:
            candidatos.append(_r)

    candidatos.sort(key=lambda x: x['score'], reverse=True)
    mejores = candidatos[:cant]

    if mejores:
        max_score_normal = max([m['score'] for m in mejores if not m.get('is_custom')] + [1])
        if max_score_normal > 0:
            for m in mejores:
                if not m.get('is_custom'): m['score'] = (m['score'] / max_score_normal) * 10

    # ─────────────────────────────────────────────────────────────────
    # PASO 6: Generar previews con el video ya descargado (sin segunda descarga)
    # ─────────────────────────────────────────────────────────────────
    progress_bar.progress(80)
    status_text.markdown(animacion_texto(t('status_previews')), unsafe_allow_html=True)

    # YouTube/Twitch descarga solo audio → no tiene video para preview local
    # Usa iframe embed en mostrar_preview_youtube automáticamente
    _tiene_video = False
    if temp_video_for_preview and os.path.exists(temp_video_for_preview):
        _ext = os.path.splitext(temp_video_for_preview)[1].lower()
        _tiene_video = _ext not in ('.m4a', '.mp3', '.wav', '.opus', '.ogg', '.aac', '.wma')

    for i, m in enumerate(mejores):
        if _tiene_video:
            preview_filename = os.path.join(carpeta_cache, f"preview_clip_{i}.mp4")
            run_ffmpeg([
                ffmpeg_exe, "-y",
                "-ss", str(m['start']), "-to", str(m['end']),
                "-i", temp_video_for_preview,
                "-c", "copy", "-avoid_negative_ts", "1", preview_filename
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if os.path.exists(preview_filename): m['preview_path'] = preview_filename
        # Si no tiene video (fallback audio-only), mostrar_preview_youtube usará iframe

    # Limpiar video temporal solo si no es un archivo local del usuario
    if not os.path.exists(url) and temp_video_for_preview and os.path.exists(temp_video_for_preview):
        try: os.remove(temp_video_for_preview)
        except: pass

    # ─────────────────────────────────────────────────────────────────
    # PASO 7: Contexto global — usar transcripciones ya hechas del Paso 4 (gratis)
    # Antes: Whisper 4 minutos extra = ~70s perdidos
    # Ahora: concatenar los primeros 3 clips ya transcritos = 0s extra
    progress_bar.progress(88)

    contexto_global = ""
    try:
        # Tomar hasta 3 clips con mejor score y unir sus contextos ya transcritos
        top3 = sorted([m for m in mejores if m.get('context') and len(m['context']) > 20],
                      key=lambda x: x.get('score', 0), reverse=True)[:3]
        contexto_global = " [...] ".join(m['context'] for m in top3)[:600]
    except: pass

    # ─────────────────────────────────────────────────────────────────
    # PASO 8: Títulos virales con IA — en paralelo + contexto global
    # ─────────────────────────────────────────────────────────────────
    progress_bar.progress(92)

    print(f"[OLLAMA DEBUG] gate_ai_titles={True}")
    status_text.markdown(animacion_texto(t('status_titles')), unsafe_allow_html=True)

    # Reuse the local Ollama client across title generation.
    try:
        _local_client_titles = get_chat_client()
        _gpt4o_model = OLLAMA_MODEL
        print(f"[OLLAMA DEBUG] cliente OK, modelo={_gpt4o_model}")
    except Exception as _ec:
        print(f"[OLLAMA] Error creando cliente: {_ec}")
        _local_client_titles = None
        _gpt4o_model = None

    print(f"[OLLAMA DEBUG] clips a procesar: {len(mejores)}")

    def _gen_titulos_uno(m):
        try:
            ctx = m.get('context', '')
            print(f"[OLLAMA DEBUG] clip {m.get('start',0)}s — contexto: {repr(ctx[:80])}")
            contexto_enriquecido = ctx
            print(f"[OLLAMA] Generando títulos clip {m.get('start',0)}s — {len(contexto_enriquecido)} chars")
            m['ai_titles'] = generar_titulos_ia(
                contexto_enriquecido, m['video_title'], categoria_elegida,
                idioma_res=idioma_nombre,
                local_client=_local_client_titles,
                gpt4o_model=_gpt4o_model
            )
            print(f"[OLLAMA] OK: {m['ai_titles']}")
        except Exception as _eg:
            print(f"[OLLAMA] Error clip {m.get('start',0)}s: {_eg}")
            m['ai_titles'] = [f"🔥 {m.get('video_title','')[:20]}", "⚡ Video Viral", "Clip detectado.", "#Viral", "Pico de energia detectado."]

    with ThreadPoolExecutor(max_workers=1) as _executor:
        list(_executor.map(_gen_titulos_uno, mejores))
    progress_bar.progress(100)
    status_text.markdown("✅ **¡Análisis completado!**")
    time.sleep(0.8)
    progress_bar.empty()
    status_text.empty()

    return mejores, energy_data_for_plot

def _yt_aspect_layout(formato_str):
    """
    Devuelve el layout CSS para recortar visualmente un iframe de YouTube
    (16:9 nativo) al aspect ratio del formato elegido.
    Retorna: (wrapper_w_px, wrapper_h_px, iframe_w%, iframe_h%, iframe_left%, iframe_top%)
    """
    _f = str(formato_str or "")
    if "9:16" in _f:
        return 320, 569, "316%", "100%", "-108%", "0"
    if "1:1" in _f:
        return 420, 420, "178%", "100%", "-39%", "0"
    if "4:5" in _f:
        return 360, 450, "222%", "100%", "-61%", "0"
    if "16:9" in _f:
        return 560, 315, "100%", "100%", "0", "0"
    # Default: vertical 9:16
    return 320, 569, "316%", "100%", "-108%", "0"


def _render_yt_iframe_player(vid, start, end, formato=None):
    """
    Preview de YouTube con IFrame Player API + CSS aspect ratio cropping.

    Ventajas vs iframe puro:
      - seekTo() garantiza arranque en `start` (parámetro ?start= a veces es ignorado)
      - Loop dentro del rango del clip (no se sale al video completo)
      - Recorte visual al formato elegido (9:16, 16:9, 1:1, 4:5) sin re-renderizar
      - Cero descarga en servidor — el video lo carga el navegador desde Google CDN
    """
    _start_safe = max(1, int(start))
    _end_safe = int(end)

    # Formato: parámetro explícito > session_state global > default 9:16
    if formato is None:
        formato = st.session_state.get("global_format", "9:16")
    _w_px, _h_px, _ifr_w, _ifr_h, _ifr_left, _ifr_top = _yt_aspect_layout(formato)

    _player_id = f"yt_p_{vid}_{_start_safe}_{_end_safe}".replace("-", "_")

    _html = f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
  html,body{{margin:0;padding:0;background:transparent;}}
  .yt-wrap{{display:flex;justify-content:center;align-items:center;width:100%;padding:8px 0;}}
  .yt-frame{{
    position:relative;
    width:{_w_px}px;
    height:{_h_px}px;
    overflow:hidden;
    border-radius:16px;
    background:#000;
    box-shadow:0 4px 14px rgba(0,0,0,0.45);
  }}
  .yt-inner{{
    position:absolute;
    width:{_ifr_w};
    height:{_ifr_h};
    left:{_ifr_left};
    top:{_ifr_top};
  }}
  .yt-inner iframe{{width:100%;height:100%;border:0;display:block;}}
  /* Mascara superior para tapar el titulo nativo de YouTube */
  .yt-mask-top{{
    position:absolute;
    top:0;
    left:0;
    right:0;
    height:64px;
    background:linear-gradient(to bottom, rgba(0,0,0,0.95) 0%, rgba(0,0,0,0.7) 50%, rgba(0,0,0,0) 100%);
    pointer-events:none;
    z-index:5;
  }}
  /* Boton de unmute (los iframes srcdoc de Streamlit son cross-origin,
     por eso el unMute() automatico falla y necesitamos un click explicito). */
  .yt-unmute-btn{{
    position:absolute;
    bottom:12px;
    right:12px;
    z-index:6;
    width:42px;
    height:42px;
    border-radius:50%;
    background:rgba(124,58,237,0.92);
    color:#fff;
    display:flex;
    align-items:center;
    justify-content:center;
    cursor:pointer;
    box-shadow:0 4px 14px rgba(0,0,0,0.55);
    border:1.5px solid rgba(255,255,255,0.25);
    transition:transform 0.15s ease,opacity 0.25s ease,background 0.15s;
    user-select:none;
    -webkit-user-select:none;
  }}
  .yt-unmute-btn:hover{{transform:scale(1.08);background:rgba(139,92,246,1);}}
  .yt-unmute-btn.hidden{{opacity:0;pointer-events:none;transform:scale(0.6);}}
  .yt-unmute-btn svg{{width:20px;height:20px;display:block;}}
  /* Pulso sutil para llamar la atencion al icono mute */
  @keyframes ytSoundPulse {{
    0%,100% {{ box-shadow:0 4px 14px rgba(0,0,0,0.55), 0 0 0 0 rgba(124,58,237,0.5); }}
    50%     {{ box-shadow:0 4px 14px rgba(0,0,0,0.55), 0 0 0 8px rgba(124,58,237,0); }}
  }}
  .yt-unmute-btn:not(.hidden){{ animation:ytSoundPulse 1.8s ease-in-out infinite; }}
</style></head>
<body>
  <div class="yt-wrap">
    <div class="yt-frame">
      <div class="yt-inner"><div id="{_player_id}"></div></div>
      <div class="yt-mask-top"></div>
      <div class="yt-unmute-btn" id="unmute_{_player_id}" title="Activar sonido">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5" fill="currentColor"/>
          <line x1="23" y1="9" x2="17" y2="15"/>
          <line x1="17" y1="9" x2="23" y2="15"/>
        </svg>
      </div>
    </div>
  </div>
  <script>
    (function(){{
      // ── Registry compartido en el documento padre ──
      // Coordina qué preview suena: pausa los demás cuando uno entra al viewport,
      // hace seekTo(start) cada vez que un preview vuelve a ser visible,
      // y maneja el desbloqueo del unMute() tras la primera interacción del usuario.
      try {{
        if (!window.parent.tyshaclip_yt) {{
          window.parent.tyshaclip_yt = {{
            players: {{}},
            activeId: null,
            userInteracted: false,
            register: function(id, player, start, iframeEl) {{
              var self = this;
              Object.keys(this.players).forEach(function(oldId){{
                var op = self.players[oldId];
                if (!op.iframe || !op.iframe.isConnected) {{
                  delete self.players[oldId];
                  if (self.activeId === oldId) self.activeId = null;
                }}
              }});
              this.players[id] = {{ player: player, start: start, iframe: iframeEl }};
            }},
            activate: function(id) {{
              var p = this.players[id];
              if (!p) return;
              var self = this;
              Object.keys(this.players).forEach(function(otherId){{
                if (otherId === id) return;
                var op = self.players[otherId];
                try {{ op.player.mute(); op.player.pauseVideo(); }} catch(_){{}}
              }});
              this.activeId = id;
              try {{
                p.player.seekTo(p.start, true);
                p.player.playVideo();
                if (this.userInteracted) {{
                  p.player.unMute();
                  // Ocultar el boton de unmute en este preview porque ya hay audio
                  try {{
                    var doc = p.iframe && p.iframe.contentDocument;
                    var btn = doc && doc.getElementById('unmute_' + id);
                    if (btn) btn.classList.add('hidden');
                  }} catch(__){{}}
                }}
              }} catch(_){{}}
            }},
            deactivate: function(id) {{
              var p = this.players[id];
              if (p) {{ try {{ p.player.mute(); p.player.pauseVideo(); }} catch(_){{}} }}
              if (this.activeId === id) this.activeId = null;
            }}
          }};
          // Primer click/teclado/touch en el padre desbloquea el unMute()
          var unlock = function() {{
            var reg = window.parent.tyshaclip_yt;
            if (!reg || reg.userInteracted) return;
            reg.userInteracted = true;
            if (reg.activeId && reg.players[reg.activeId]) {{
              try {{ reg.players[reg.activeId].player.unMute(); }} catch(_){{}}
            }}
          }};
          try {{
            window.parent.document.addEventListener('click', unlock, true);
            window.parent.document.addEventListener('keydown', unlock, true);
            window.parent.document.addEventListener('touchstart', unlock, true);
          }} catch(_){{}}
        }}
      }} catch(_){{}}

      function bootPlayer(){{
        new YT.Player('{_player_id}', {{
          videoId: '{vid}',
          host: 'https://www.youtube-nocookie.com',
          playerVars: {{
            start: {_start_safe},
            end: {_end_safe},
            autoplay: 0,
            mute: 1,
            controls: 0,
            rel: 0,
            modestbranding: 1,
            playsinline: 1,
            enablejsapi: 1,
            iv_load_policy: 3,
            disablekb: 1,
            fs: 0
          }},
          events: {{
            onReady: function(e){{
              var iframeEl = null;
              var registry = null;
              try {{
                iframeEl = window.frameElement;
                registry = window.parent.tyshaclip_yt;
              }} catch(_){{}}

              // ── Unmute button: funciona SIEMPRE (incluso con iframes cross-origin) ──
              // El boton vive dentro de este iframe, asi que no hay restriccion de origen.
              var unmuteBtn = document.getElementById('unmute_{_player_id}');
              if (unmuteBtn) {{
                unmuteBtn.addEventListener('click', function(ev){{
                  ev.preventDefault();
                  ev.stopPropagation();
                  try {{
                    e.target.unMute();
                    e.target.setVolume(80);
                    e.target.playVideo();
                  }} catch(__){{}}
                  unmuteBtn.classList.add('hidden');
                  // Marcar el registro como interactuado para los demas previews
                  try {{
                    var reg = window.parent.tyshaclip_yt;
                    if (reg) reg.userInteracted = true;
                  }} catch(__){{}}
                }}, false);
              }}

              if (registry && iframeEl) {{
                registry.register('{_player_id}', e.target, {_start_safe}, iframeEl);

                // Click dentro de este iframe también cuenta como interacción
                try {{
                  document.addEventListener('click', function(){{
                    var reg = window.parent.tyshaclip_yt;
                    if (reg && !reg.userInteracted) {{
                      reg.userInteracted = true;
                      if (reg.activeId && reg.players[reg.activeId]) {{
                        try {{ reg.players[reg.activeId].player.unMute(); }} catch(__){{}}
                      }}
                    }}
                  }}, true);
                }} catch(__){{}}

                // Observer ejecutado en el realm del padre para medir bien la visibilidad
                try {{
                  var ParentIO = window.parent.IntersectionObserver;
                  var io = new ParentIO(function(entries){{
                    entries.forEach(function(entry){{
                      if (entry.intersectionRatio >= 0.5) {{
                        registry.activate('{_player_id}');
                      }} else if (entry.intersectionRatio < 0.1) {{
                        registry.deactivate('{_player_id}');
                      }}
                    }});
                  }}, {{ threshold: [0.0, 0.1, 0.5] }});
                  io.observe(iframeEl);
                }} catch(__){{
                  try {{ e.target.seekTo({_start_safe}, true); e.target.playVideo(); }} catch(___){{}}
                }}
              }} else {{
                // Cross-origin: no se puede coordinar. Comportamiento clásico.
                try {{ e.target.seekTo({_start_safe}, true); e.target.playVideo(); }} catch(_){{}}
              }}
            }},
            onStateChange: function(e){{
              if(e.data === YT.PlayerState.ENDED){{
                try{{ e.target.seekTo({_start_safe}, true); e.target.playVideo(); }}catch(_){{}}
              }}
            }}
          }}
        }});
      }}
      if(window.YT && window.YT.Player){{ bootPlayer(); }}
      else{{
        var prev = window.onYouTubeIframeAPIReady;
        window.onYouTubeIframeAPIReady = function(){{
          if(prev) prev();
          bootPlayer();
        }};
        var s = document.createElement('script');
        s.src = 'https://www.youtube.com/iframe_api';
        document.head.appendChild(s);
      }}
    }})();
  </script>
</body></html>"""
    components.html(_html, height=_h_px + 30, scrolling=False)


def mostrar_preview_youtube(url, start, end, clip_data=None, formato=None):
    start = int(start); end = int(end)

    _es_yt = ("youtube.com" in url or "youtu.be" in url) and not os.path.exists(url)

    # ── YouTube → SIEMPRE IFrame Player API + CSS aspect ratio crop ──
    # El recorte visual al formato elegido es instantáneo (solo CSS).
    # Saltamos preview_path porque el iframe es format-aware y vive en el navegador.
    if _es_yt:
        vid = obtener_id_video(url)
        _render_yt_iframe_player(vid, start, end, formato=formato)
        return

    # ── No-YouTube: preview_path (segmento ya cortado) > archivo completo ──
    if clip_data and 'preview_path' in clip_data and os.path.exists(clip_data['preview_path']):
        _psize = os.path.getsize(clip_data['preview_path'])
        if _psize > 5000:
            try:
                st.video(clip_data['preview_path'])
                return
            except Exception as _e:
                print(f"⚠️ Preview falló: {_e}")
        else:
            print(f"⚠️ Preview corrupto ({_psize} bytes), usando embed")

    # ── Archivo local del usuario (sin preview_path o falló) ──
    if os.path.exists(url):
        st.video(url, start_time=start)
        return

    if "facebook.com" in url or "fb.watch" in url:
        direct_url = obtener_stream_directo(url)
        if direct_url:
            try: st.video(direct_url, start_time=start); return
            except: pass
        st.warning(t('fb_warning'))
        return
    if "twitch.tv" in url:
        src = ""
        if "/clip/" in url:
            try: src = f"https://clips.twitch.tv/embed?clip={url.split('/clip/')[1].split('?')[0].split('/')[0]}&parent=localhost&parent=127.0.0.1"
            except: pass
        elif "/videos/" in url:
            try: src = f"https://player.twitch.tv/?video={url.split('/videos/')[1].split('?')[0]}&parent=localhost&parent=127.0.0.1&time={start}s"
            except: pass
        if src:
            st.markdown(f'<iframe src="{src}" frameborder="0" allowfullscreen="true" scrolling="no" height="450" width="100%"></iframe>', unsafe_allow_html=True)
            st.caption(t('preview_note')) 
            return
    try: st.video(url, start_time=start)
    except: st.error(t('preview_error'))

# --- INTERFAZ ---
lang_map = {"ES": "es", "EN": "en"}
rev_lang_map = {"es": "ES", "en": "EN"}

# Defaults de colores y fuente por estilo de subtítulo
SUB_DEFAULTS = {
    "Normal (Caja)":  {"box": "#FACC15", "txt": "#FFFFFF", "font": "The Bold Font"},
    "🎵 TikTok":      {"box": "#000000", "txt": "#FFFFFF", "font": "The Bold Font"},
    "🖤 Clean Box":   {"box": "#000000", "txt": "#FFFFFF", "font": "The Bold Font"},
    "🔥 Hormozi":     {"box": "#1a1a1a", "txt": "#f59e0b", "font": "The Bold Font"},
    "⚡ Flash Ultra": {"box": "#7c3aed", "txt": "#FFFFFF", "font": "Montserrat Black"},
    "💄 Beauty Box":  {"box": "#fce7f3", "txt": "#9d174d", "font": "Montserrat Black"},
    "🎤 Karaoke Pro": {"box": "#1e3a5f", "txt": "#67e8f9", "font": "The Bold Font"},
    "🎬 Cine":        {"box": "#111111", "txt": "#FFFFFF", "font": "Roboto Bold"},
    "🟫 Minecraft":   {"box": "#5c4033", "txt": "#8bc34a", "font": "Minecraft"},
    "🚫 Desactivado": {"box": "#000000", "txt": "#FFFFFF", "font": "The Bold Font"},
}
FONTS_DISPONIBLES = ["The Bold Font", "Montserrat Black", "Roboto Bold", "Minecraft", "Impact", "Arial Black"]

if en_vista_carga:
    qp = st.query_params

    # ── Leer ?url= del input custom ──
    if "url" in qp and qp["url"]:
        _raw_url = qp["url"]
        st.query_params.clear()
        _url_limpia, _es_valida, _msg_error = validar_url(_raw_url)
        if _es_valida:
            if "share/" in _url_limpia:
                _url_limpia = resolver_url_compartida(_url_limpia)
            st.session_state.url_actual = _url_limpia
            st.session_state.clips_detectados = []
            st.session_state.energy_data = []
            st.session_state.videos_procesados = {}
            st.session_state.show_manual = False
            st.session_state.current_thumbnail = None
            st.session_state.current_title = 'Video Detectado'
            st.session_state.duracion_total = 0
            st.session_state['pistas_audio_detectadas'] = []
            st.rerun()
        else:
            st.toast(f"🔒 {_msg_error}", icon="🚫")

    if "lang" in qp and qp["lang"] in lang_map:
        new_lang = lang_map[qp["lang"]]
        if new_lang != st.session_state.language:
            st.session_state.language = new_lang
            st.query_params.clear()
            st.rerun()

    lang_actual = rev_lang_map.get(st.session_state.language, "EN")
    lang_otro   = "EN" if lang_actual == "ES" else "ES"

    import base64 as _b64
    _logo_path = os.path.join(carpeta_actual, "marcadeaguainicio.png")
    _logo_b64 = ""
    if os.path.exists(_logo_path):
        with open(_logo_path, "rb") as _lf:
            _logo_b64 = _b64.b64encode(_lf.read()).decode()


    st.markdown(f"""
<style>
/* ── FONDO TRANSPARENTE — deja ver el body spatial ── */
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"],
[data-testid="stAppViewBlockContainer"] {{
    background: transparent !important;
}}
[data-testid="stHeader"] {{ display: none !important; }}
[data-testid="stSidebar"] {{ display: none !important; }}
body {{ background: #0a0a0f !important; }}

/* ── OVERRIDE GLOBAL border-radius input dentro de la card ── */
[data-testid="stVerticalBlockBorderWrapper"] * {{
    --border-radius: 13px !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] div[class*="InputContainer"],
[data-testid="stVerticalBlockBorderWrapper"] div[class*="input"],
[data-testid="stVerticalBlockBorderWrapper"] div[class*="Input"] {{
    border-radius: 13px !important;
}}

/* ── SPATIAL GRADIENT en body ── */
body::before {{
    content: '';
    position: fixed; inset: 0; z-index: -1; pointer-events: none;
    background:
        radial-gradient(ellipse 90% 65% at 50% -5%, rgba(120,70,255,0.30) 0%, transparent 55%),
        radial-gradient(ellipse 55% 45% at 8%  65%, rgba(80,50,200,0.12) 0%, transparent 50%),
        radial-gradient(ellipse 50% 55% at 92% 80%, rgba(100,50,220,0.10) 0%, transparent 50%);
}}

/* ── LAYOUT ── */
.block-container {{
    padding-top: 0 !important;
    padding-bottom: 0 !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
    max-width: 680px !important;
    margin: 0 auto !important;
}}

/* ── HEADER FIJO: logo izq, pills der ── */
#land-header {{
    position: fixed; top: 0; left: 0; right: 0; z-index: 9999;
    display: flex; align-items: center; justify-content: space-between;
    padding: 20px 28px;
    pointer-events: none;
}}
#land-logo img {{
    height: 26px; object-fit: contain;
    filter: brightness(0) invert(1);
    opacity: 0.88;
    pointer-events: auto;
}}
#land-pills {{
    display: flex; gap: 4px; align-items: center;
    pointer-events: auto;
}}
.lp-pill {{
    padding: 5px 14px; border-radius: 50px; font-size: 11px; font-weight: 600;
    border: 1px solid rgba(255,255,255,0.08);
    background: rgba(255,255,255,0.04);
    color: #52525b; text-decoration: none;
    transition: all 0.2s; display: inline-block;
    backdrop-filter: blur(10px);
}}
.lp-pill.on {{
    background: rgba(255,255,255,0.09);
    border-color: rgba(255,255,255,0.14);
    color: #d4d4d8;
}}
.lp-pill:hover {{ color: #a1a1aa; }}

/* ── EYEBROW ── */
.land-eyebrow {{
    font-size: 10px; font-weight: 600; letter-spacing: 2.5px; text-transform: uppercase;
    background: linear-gradient(90deg, #52525b 0%, #a1a1aa 40%, #52525b 100%);
    background-size: 200% auto;
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text;
    animation: ey-shimmer 4s linear infinite; display: inline-block;
    margin-bottom: 22px;
}}
@keyframes ey-shimmer {{ 0%{{background-position:200% center;}} 100%{{background-position:-200% center;}} }}

/* ── TAGLINE ── */
.land-tagline {{
    font-size: 17px; font-weight: 400; color: rgba(228,228,231,0.55);
    line-height: 1.65; margin-bottom: 32px;
}}
.land-tagline strong {{ color: #e4e4e7; font-weight: 600; }}

/* ── GLASS CARD — color más visible como el HTML ── */
[data-testid="stVerticalBlockBorderWrapper"] {{
    background: rgba(255,255,255,0.07) !important;
    border: 1px solid rgba(255,255,255,0.13) !important;
    border-radius: 22px !important;
    backdrop-filter: blur(28px) !important;
    -webkit-backdrop-filter: blur(28px) !important;
    box-shadow:
        0 1px 0 rgba(255,255,255,0.10) inset,
        0 28px 56px rgba(0,0,0,0.4) !important;
    padding: 14px 16px !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] > div,
[data-testid="stVerticalBlockBorderWrapper"] > div > div {{
    background: transparent !important;
}}

/* ── INPUT — quitar pastilla, override nuclear ── */
[data-testid="stVerticalBlockBorderWrapper"] [data-baseweb="input"],
[data-testid="stVerticalBlockBorderWrapper"] [data-baseweb="input"] > div,
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stTextInput"] div[class],
[data-testid="stVerticalBlockBorderWrapper"] div[data-baseweb="input"] {{
    border-radius: 13px !important;
    background: rgba(255,255,255,0.05) !important;
    border: 1px solid rgba(255,255,255,0.10) !important;
    box-shadow: none !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-baseweb="input"]:focus-within,
[data-testid="stVerticalBlockBorderWrapper"] div[data-baseweb="input"]:focus-within {{
    border-color: rgba(168,85,247,0.45) !important;
    background: rgba(168,85,247,0.04) !important;
    box-shadow: 0 0 0 3px rgba(168,85,247,0.09) !important;
}}
/* El input en sí */
[data-testid="stVerticalBlockBorderWrapper"] input,
[data-testid="stVerticalBlockBorderWrapper"] [data-baseweb="base-input"] {{
    background: transparent !important;
    border: none !important;
    border-radius: 13px !important;
    color: #e4e4e7 !important;
    font-size: 14px !important;
    padding-left: 44px !important;
    box-shadow: none !important;
    outline: none !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] input::placeholder {{
    color: #3f3f46 !important;
}}

/* ── UPLOADER ── */
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] section {{
    background: rgba(255,255,255,0.02) !important;
    border: 1.5px dashed rgba(255,255,255,0.07) !important;
    border-radius: 18px !important;
    padding: 32px 20px !important;
    transition: all 0.25s !important;
    flex-direction: column !important;
    align-items: center !important;
    justify-content: center !important;
    gap: 12px !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] section:hover {{
    border-color: rgba(168,85,247,0.28) !important;
    background: rgba(168,85,247,0.03) !important;
}}
/* El div interno también en columna */
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] section > div {{
    flex-direction: column !important;
    align-items: center !important;
    gap: 10px !important;
    width: 100% !important;
    text-align: center !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] section span {{
    color: #71717a !important; font-size: 13px !important; font-weight: 500 !important;
    text-align: center !important; display: block !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] section small {{
    color: #3f3f46 !important; font-size: 10px !important;
    text-align: center !important; display: block !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] button {{
    background: linear-gradient(135deg, rgba(168,85,247,0.18), rgba(124,58,237,0.13)) !important;
    border: 1px solid rgba(168,85,247,0.30) !important;
    color: #c084fc !important; border-radius: 12px !important;
    font-size: 12px !important; font-weight: 600 !important;
    padding: 8px 22px !important; box-shadow: none !important;
    display: block !important; margin: 0 auto !important;
}}
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stFileUploader"] button:hover {{
    background: linear-gradient(135deg, rgba(168,85,247,0.28), rgba(124,58,237,0.22)) !important;
    color: #d8b4fe !important;
}}

/* ── DIVIDER ── */
.land-divider {{
    display: flex; align-items: center; gap: 12px;
    font-size: 10px; letter-spacing: 1.2px; text-transform: uppercase;
    color: #27272a; margin: 10px 0;
}}
.land-divider::before, .land-divider::after {{
    content: ''; flex: 1; height: 1px; background: rgba(255,255,255,0.05);
}}

/* ── REC PULSE ── */
.land-rec {{
    display: flex; align-items: center; justify-content: center; gap: 7px;
    margin-top: 10px; padding: 9px 14px; border-radius: 12px;
    background: linear-gradient(135deg, rgba(167,139,250,0.06), rgba(124,58,237,0.04));
    border: 1px solid rgba(167,139,250,0.10);
    font-size: 11px; color: #71717a;
}}
.land-rec strong {{ color: #a78bfa; font-weight: 600; }}
@keyframes rec-pulse {{ 0%,100%{{color:#3f3f46;}} 50%{{color:#a1a1aa;}} }}
</style>

<!-- Header: logo izquierda, pills derecha -->
<script>
(function() {{
  function fixInputRadius() {{
    document.querySelectorAll(
      '[data-baseweb="input"], [data-baseweb="base-input"], ' +
      '[data-testid="stTextInput"] div, [data-testid="stTextInput"] input'
    ).forEach(function(el) {{
      el.style.setProperty('border-radius', '13px', 'important');
    }});
  }}
  fixInputRadius();
  new MutationObserver(fixInputRadius).observe(document.body, {{
    childList: true, subtree: true,
    attributes: true, attributeFilter: ['style']
  }});
}})();
</script>

<div id="land-header">
  <div id="land-logo">
    <img src='data:image/png;base64,{_logo_b64}' alt='TyshaClip'>
  </div>
  <div id="land-pills">
    <span class="lp-pill on">{lang_actual}</span>
    <a class="lp-pill" href="?lang={lang_otro}" style="cursor:pointer;text-decoration:none;">{lang_otro}</a>
  </div>
</div>
""", unsafe_allow_html=True)

    # Espacio para el header fijo
    st.markdown("<div style='height:80px;'></div>", unsafe_allow_html=True)

    # Sin columnas — centrado con CSS
    st.markdown("<div style='height:8vh;'></div>", unsafe_allow_html=True)

    # Eyebrow + tagline
    st.markdown(f"""
    <div style='text-align:center;'>
        <div style='font-size:clamp(36px,9vw,62px);font-weight:800;letter-spacing:clamp(4px,2vw,12px);color:#e4e4e7;margin-bottom:16px;margin-top:-30px;line-height:1;white-space:nowrap;'>Tysha<span style='color:#a855f7;'>Clip</span></div>
        <div class='land-eyebrow'>{t('land_eyebrow')}</div>
    </div>
    <div class='land-tagline' style='text-align:center;'>
        {t('land_tagline')}
    </div>
    """, unsafe_allow_html=True)

    # Glass card
    def _procesar_url_input():
        """Callback ligero de on_change — NO hace llamadas de red."""
        url = st.session_state.get("temp_url", "").strip()
        if url:
            st.session_state["_url_pendiente"] = url

    def _resolver_url_pendiente():
        """Procesa la URL pendiente en el flujo principal (fuera del callback)."""
        url = st.session_state.pop("_url_pendiente", None)
        if not url:
            return
        pass  # All features are free in the local edition.
        st.session_state.clips_detectados = []
        st.session_state.energy_data = []
        st.session_state.videos_procesados = {}
        st.session_state.show_manual = False
        url_limpia, es_valida, msg_error = validar_url(url)
        if not es_valida:
            st.session_state.url_actual = ""
            log_seguridad("URL_RECHAZADA", f"{msg_error} | URL: {url[:80]}")
            st.toast(f"🔒 {msg_error}", icon="🚫")
            return
        if "share/" in url_limpia:
            url_limpia = resolver_url_compartida(url_limpia)
        st.session_state.url_actual = url_limpia
        st.session_state["_url_just_resolved"] = True

        if not os.path.exists(url_limpia):
            info = None
            _es_yt_val = "youtube.com" in url_limpia or "youtu.be" in url_limpia
            _pot_val = {**_YTDLP_PO_TOKEN_OPTS, **_cookie_options()} if _es_yt_val else {}
            for _ei_opts in [
                {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **YTDLP_JS, **_pot_val},
                {'quiet': True, 'ignoreerrors': True, 'skip_download': True, **_pot_val},
            ]:
                try:
                    with yt_dlp.YoutubeDL(_ei_opts) as ydl:
                        info = ydl.extract_info(url_limpia, download=False)
                    if info: break
                except Exception as e:
                    print(f"[procesar_link] error: {e}")
                    continue
            if info:
                _yid = obtener_id_video(url_limpia)
                _td = f"https://img.youtube.com/vi/{_yid}/maxresdefault.jpg" if _yid and "youtube" in url_limpia else None
                _thumbs = info.get('thumbnails', [])
                _bt = max(_thumbs, key=lambda t: t.get('width', 0), default={}).get('url') if _thumbs else None
                st.session_state.current_thumbnail = _bt or info.get('thumbnail') or _td
                st.session_state.current_title = info.get('title') or obtener_titulo_oembed(url_limpia) or 'Video Detectado'
                _dur_val = int(info.get('duration') or 0)
                st.session_state.duracion_total = _dur_val if _dur_val > 0 else obtener_duracion(url_limpia)
                st.session_state.pop('v6_rango_slider', None)
                st.session_state['pistas_audio_detectadas'] = _extraer_pistas_de_info(info)
            else:
                _yid = obtener_id_video(url_limpia)
                if _yid and "youtube" in url_limpia:
                    st.session_state.current_thumbnail = f"https://img.youtube.com/vi/{_yid}/maxresdefault.jpg"
                    st.session_state.current_title = obtener_titulo_oembed(url_limpia) or 'Video Detectado'
                else:
                    _th, _ti = obtener_info_rapida(url_limpia)
                    st.session_state.current_thumbnail = _th
                    st.session_state.current_title = _ti or 'Video Detectado'
                st.session_state.duracion_total = obtener_duracion(url_limpia)
                st.session_state.pop('v6_rango_slider', None)
                st.session_state['pistas_audio_detectadas'] = []
        else:
            st.session_state.current_thumbnail = extraer_miniatura_local(url_limpia) if hasattr(cv2, 'VideoCapture') else None
            st.session_state.current_title = os.path.splitext(os.path.basename(url_limpia))[0].replace("_", " ")
            st.session_state.duracion_total = obtener_duracion(url_limpia)
            st.session_state.pop('v6_rango_slider', None)
            st.session_state['pistas_audio_detectadas'] = []

    # ── Resolver URL pendiente en el flujo principal ──────────────────
    _resolver_url_pendiente()
    # Si _resolver_url_pendiente() cargó una URL nueva, rerrunear para
    # que en_vista_carga se recalcule y muestre el editor
    if st.session_state.get("_url_just_resolved"):
        st.session_state.pop("_url_just_resolved", None)
        st.rerun()

    with st.container(border=True):

        # ── MutationObserver en parent: fuerza border-radius 13px permanentemente ──
        import streamlit.components.v1 as _components
        _components.html("""<script>
(function() {
  function fix() {
    window.parent.document.querySelectorAll('[data-baseweb="input"]').forEach(function(el) {
      el.style.setProperty('border-radius', '13px', 'important');
      el.style.setProperty('overflow', 'hidden', 'important');
    });
    window.parent.document.querySelectorAll('[data-baseweb="input"] > div').forEach(function(el) {
      el.style.setProperty('border-radius', '13px', 'important');
    });
  }
  fix();
  new MutationObserver(fix).observe(window.parent.document.body, {childList:true, subtree:true});
})();
</script>""", height=0)

        st.text_input(t('paste_link'), placeholder=t('placeholder'),
                      label_visibility="collapsed", key="temp_url", on_change=_procesar_url_input)

        st.markdown(
            f"<div style='text-align:center;margin:-6px 0 8px;'>"
            f"<span style='font-size:10px;color:#3f3f46;line-height:1.4;'>"
            f"{t('rights_disclaimer')}"
            f"</span></div>",
            unsafe_allow_html=True
        )

        st.markdown(f"<div class='land-divider'>{t('or_upload')}</div>", unsafe_allow_html=True)

        uploaded_file = st.file_uploader(t('upload_local'), type=['mp4', 'mov', 'avi', 'mkv'],
                                          label_visibility="collapsed")

        st.markdown(f"""<div class='land-rec'>
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="rgba(167,139,250,0.8)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 2a7 7 0 0 1 7 7c0 3.5-2.5 6-4 7.5V18a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1v-1.5C7.5 15 5 12.5 5 9a7 7 0 0 1 7-7z"/>
    <line x1="9" y1="21" x2="15" y2="21"/>
  </svg>
  {t('land_upload_hint')}
</div>""", unsafe_allow_html=True)

    if uploaded_file is not None:
        MAX_UPLOAD_BYTES = 5368709120
        if uploaded_file.size > MAX_UPLOAD_BYTES:
            size_gb = uploaded_file.size / (1024**3)
            st.error(t('file_too_big').format(size_gb=size_gb))
        else:
            # ── SANITIZACIÓN DE NOMBRE (prevenir Path Traversal) ──────────────
            # 1. Eliminar cualquier componente de ruta (../../etc)
            safe_name = os.path.basename(uploaded_file.name)
            # 2. Permitir solo caracteres alfanuméricos, guiones, puntos y guiones bajos
            safe_name = re.sub(r'[^\w.\-]', '_', safe_name)
            # 3. Evitar nombres vacíos o solo puntos
            if not safe_name or safe_name.strip('.') == '':
                safe_name = f"upload_{secrets.token_hex(8)}.mp4"
            # 4. Construir ruta y verificar que esté dentro de carpeta_cache
            save_path = os.path.abspath(os.path.join(carpeta_cache, safe_name))
            if not save_path.startswith(os.path.abspath(carpeta_cache) + os.sep):
                st.error(t('file_name_error'))
                st.stop()
            # ─────────────────────────────────────────────────────────────────
            st.info(t('loading_local'))
            with open(save_path, "wb") as f: f.write(uploaded_file.getbuffer())
            st.session_state.url_actual = save_path
            st.session_state.current_title = os.path.splitext(safe_name)[0].replace("_", " ").replace("-", " ")
            st.session_state.current_thumbnail = extraer_miniatura_local(save_path)
            st.session_state.duracion_total = obtener_duracion(save_path)
            st.rerun()

    # ══ SECCIONES FULL WIDTH ══
    st.markdown("""
<style>
.fw-breakout{width:100vw;position:relative;left:50%;right:50%;margin-left:-50vw;margin-right:-50vw;}
.scroll-hint-land{display:flex;flex-direction:column;align-items:center;gap:4px;margin:20px auto 0;animation:bob-l 2.2s ease-in-out infinite;}
@keyframes bob-l{0%,100%{transform:translateY(0)}50%{transform:translateY(8px)}}
.sl-l{width:1px;height:32px;background:linear-gradient(to bottom,transparent,rgba(255,255,255,0.12));}
.sd-l{width:3px;height:3px;border-radius:50%;background:rgba(255,255,255,0.15);}
.land-features{padding:40px 40px;border-bottom:1px solid rgba(255,255,255,0.05);display:flex;align-items:center;justify-content:center;gap:8px;flex-wrap:wrap;}
.lf-chip{font-size:12px;color:#71717a;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.07);border-radius:999px;padding:6px 16px;white-space:nowrap;letter-spacing:0.01em;}
.how-section{padding:90px 40px;border-bottom:1px solid rgba(255,255,255,0.05);}
.how-label{font-size:10px;font-weight:600;letter-spacing:2.5px;text-transform:uppercase;color:#3f3f46;text-align:center;margin-bottom:56px;}
.how-steps{display:grid;grid-template-columns:1fr 1fr 1fr;max-width:860px;margin:0 auto;position:relative;}
.how-steps::before{content:'';position:absolute;top:28px;left:calc(16.6% + 14px);right:calc(16.6% + 14px);height:1px;background:linear-gradient(90deg,rgba(168,85,247,0.2),rgba(168,85,247,0.1),rgba(168,85,247,0.2));z-index:0;}
.how-step{display:flex;flex-direction:column;align-items:center;text-align:center;padding:0 28px;position:relative;z-index:1;}
.how-num{width:56px;height:56px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:#09090b;border:1px solid rgba(168,85,247,0.25);color:#a78bfa;margin-bottom:20px;}
.how-step.active .how-num{background:rgba(168,85,247,0.08);border-color:rgba(168,85,247,0.45);box-shadow:0 0 24px rgba(168,85,247,0.15);color:#c084fc;}
.how-title{font-size:14px;font-weight:600;color:#d4d4d8;margin-bottom:8px;}
.how-desc{font-size:12px;color:#52525b;line-height:1.65;max-width:160px;}
.land-phones-sec{padding:80px 40px 70px;display:flex;justify-content:center;gap:20px;}
.lp-phone{width:130px;flex-shrink:0;border-radius:24px;border:1.5px solid rgba(255,255,255,0.09);background:rgba(255,255,255,0.03);overflow:hidden;transition:transform .3s,border-color .3s;}
.lp-phone:hover{transform:translateY(-5px);}
.lp-phone.cp{border-color:rgba(168,85,247,0.30);box-shadow:0 0 50px rgba(168,85,247,0.14),0 24px 48px rgba(0,0,0,0.5);transform:translateY(-18px);}
.lp-phone.cp:hover{transform:translateY(-22px);}
.lp-notch{width:36px;height:6px;border-radius:3px;background:rgba(255,255,255,0.06);margin:12px auto 8px;}
.lp-screen{aspect-ratio:9/16;margin:0 8px 8px;border-radius:16px;overflow:hidden;position:relative;display:flex;align-items:flex-end;}
.lp-bg{width:100%;height:100%;position:absolute;inset:0;}
.lpg1{background:linear-gradient(160deg,#1a0533,#6d28d9,#0c1445);}
.lpg2{background:linear-gradient(160deg,#0c1445,#1d4ed8,#052e16);}
.lpg3{background:linear-gradient(160deg,#14532d,#15803d,#1a0533);}
.lp-ov{position:absolute;inset:0;background:linear-gradient(to top,rgba(0,0,0,0.72),transparent 50%);}
.lp-content{position:relative;z-index:1;padding:10px;width:100%;}
.lp-bar{height:3px;border-radius:2px;background:rgba(255,255,255,0.15);margin-bottom:7px;overflow:hidden;}
.lp-bar-fill{height:100%;border-radius:2px;background:linear-gradient(90deg,#a855f7,#7c3aed);animation:lpbf 3s ease-in-out infinite;}
@keyframes lpbf{0%{width:15%}50%{width:90%}100%{width:15%}}
.lp-plat{display:inline-block;padding:2px 8px;border-radius:20px;font-size:8px;font-weight:700;margin-bottom:5px;}
.lpp-yt{background:rgba(248,113,113,0.22);color:#fca5a5;}
.lpp-tt{background:rgba(129,140,248,0.22);color:#a5b4fc;}
.lpp-ig{background:rgba(240,171,252,0.22);color:#f0abfc;}
.lp-title{font-size:9px;font-weight:600;color:#e4e4e7;line-height:1.3;margin-bottom:3px;}
.lp-views{font-size:8px;color:rgba(255,255,255,0.4);}
.land-sep{height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,0.07),transparent);}
.land-chat-wrap{padding:70px 0 0;}
.land-chat{max-width:620px;margin:0 auto;padding:0 24px;display:flex;flex-direction:column;gap:14px;}
.land-chat-lbl{font-size:10px;font-weight:600;letter-spacing:2.5px;text-transform:uppercase;color:#3f3f46;text-align:center;margin-bottom:22px;}
.lc-bub{padding:18px 20px;border-radius:22px;font-size:13px;line-height:1.7;color:#a1a1aa;max-width:85%;}
.lc-bub-l{align-self:flex-start;border-bottom-left-radius:5px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.07);backdrop-filter:blur(12px);}
.lc-bub-r{align-self:flex-end;border-bottom-right-radius:5px;background:rgba(168,85,247,0.08);border:1px solid rgba(168,85,247,0.17);backdrop-filter:blur(12px);}
.lc-stars{font-size:10px;color:#a1a1aa;letter-spacing:1.5px;margin-bottom:9px;}
.lc-meta{display:flex;align-items:center;gap:8px;margin-top:11px;}
.lc-av{width:26px;height:26px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;flex-shrink:0;}
.av-p{background:rgba(168,85,247,0.2);border:1px solid rgba(168,85,247,0.3);color:#c084fc;}
.av-b{background:rgba(96,165,250,0.2);border:1px solid rgba(96,165,250,0.3);color:#93c5fd;}
.av-g{background:rgba(52,211,153,0.2);border:1px solid rgba(52,211,153,0.3);color:#6ee7b7;}
.lc-name{font-size:11px;font-weight:600;color:#71717a;}
.lc-handle{font-size:10px;color:#3f3f46;}
.land-footer{padding:40px 40px 48px;border-top:1px solid rgba(255,255,255,0.05);display:flex;flex-direction:column;align-items:center;gap:16px;margin-top:60px;}
.land-footer-logo{font-size:13px;font-weight:700;letter-spacing:-0.3px;color:#3f3f46;}
.land-footer-links{display:flex;gap:24px;align-items:center;}
.land-footer-links a{font-size:11px;color:#27272a;text-decoration:none;transition:color .2s;letter-spacing:0.2px;}
.land-footer-links a:hover{color:#71717a;}
.land-footer-dot{width:2px;height:2px;border-radius:50%;background:#27272a;}
.land-footer-copy{font-size:10px;color:#27272a;letter-spacing:0.3px;}

/* ══════════════════════════════════════
   📱 MOBILE RESPONSIVE — previene scroll horizontal
   ══════════════════════════════════════ */

/* 1. Raíz: nunca desborde horizontalmente */
html, body {
  overflow-x: hidden !important;
  max-width: 100vw !important;
}

/* 2. fw-breakout: en móvil se comporta normal, sin el truco 100vw */
@media (max-width: 768px) {
  .fw-breakout {
    width: 100% !important;
    position: static !important;
    left: auto !important;
    margin-left: 0 !important;
    margin-right: 0 !important;
    overflow-x: hidden !important;
  }

  /* Stats: 1 columna en móvil */
  .land-stats {
    grid-template-columns: 1fr !important;
  }
  .land-stat {
    border-right: none !important;
    border-bottom: 1px solid rgba(255,255,255,0.05);
    padding: 28px 20px !important;
  }
  .land-stat:last-child { border-bottom: none; }

  /* Cómo funciona: 1 columna vertical */
  .how-section { padding: 50px 20px !important; }
  .how-steps {
    grid-template-columns: 1fr !important;
    gap: 32px;
  }
  .how-steps::before { display: none !important; }
  .how-desc { max-width: 100% !important; }

  /* Teléfonos: solo el central visible */
  .land-phones-sec {
    padding: 40px 20px 40px !important;
    gap: 12px !important;
  }
  .lp-phone:not(.cp) { display: none !important; }
  .lp-phone.cp { width: 110px !important; transform: translateY(0) !important; }

  /* Chat / reviews: ancho completo */
  .land-chat { padding: 0 12px !important; }
  .lc-bub { max-width: 100% !important; }

  /* Footer: texto más pequeño */
  .land-footer { padding: 32px 20px 40px !important; }
  .land-footer-links { gap: 14px !important; flex-wrap: wrap; justify-content: center; }

  /* TyshaClip title: más pequeño en móvil */
  .land-tagline { font-size: 15px !important; }
}

/* 3. Columnas de Streamlit en móvil: apilar verticalmente */
@media (max-width: 640px) {
  /* Tarjetas de clips y editor manual */
  [data-testid="stHorizontalBlock"] {
    flex-direction: column !important;
    gap: 12px !important;
  }
  [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
    width: 100% !important;
    min-width: 100% !important;
    flex: none !important;
  }

  /* Header fijo: padding reducido */
  #land-header { padding: 14px 16px !important; }

  /* Glass card: padding reducido */
  [data-testid="stVerticalBlockBorderWrapper"] {
    padding: 10px 10px !important;
  }

  /* Block container: sin padding lateral excesivo */
  .block-container {
    padding-left: 0.75rem !important;
    padding-right: 0.75rem !important;
  }
}
</style>
""", unsafe_allow_html=True)

    st.markdown(f"""
<div class="fw-breakout">
  <div class="land-features">
    <span class="lf-chip">8 layouts</span>
    <span class="lf-chip">10 {t('land_stats_time')}</span>
    <span class="lf-chip">4 {t('land_stats_sat')}</span>
    <span class="lf-chip">YouTube · TikTok · Instagram · Twitch · Facebook · Vimeo</span>
  </div>
  <div class="how-section">
    <div class="how-label">{t('land_how_label')}</div>
    <div class="how-steps">
      <div class="how-step">
        <div class="how-num"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></div>
        <div class="how-title">{t('land_step1_title')}</div>
        <div class="how-desc">{t('land_step1_desc')}</div>
      </div>
      <div class="how-step active">
        <div class="how-num"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 1v4M12 19v4M4.22 4.22l2.83 2.83M16.95 16.95l2.83 2.83M1 12h4M19 12h4M4.22 19.78l2.83-2.83M16.95 7.05l2.83-2.83"/></svg></div>
        <div class="how-title">{t('land_step2_title')}</div>
        <div class="how-desc">{t('land_step2_desc')}</div>
      </div>
      <div class="how-step">
        <div class="how-num"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></div>
        <div class="how-title">{t('land_step3_title')}</div>
        <div class="how-desc">{t('land_step3_desc')}</div>
      </div>
    </div>
  </div>
  <div class="land-footer">
    <div class="land-footer-logo">TyshaClip</div>
    <div class="land-footer-links">
      <a href="https://github.com/nixon-pnt/TyshaClip" target="_blank" rel="noopener noreferrer">GitHub</a>
      <div class="land-footer-dot"></div>
      <a href="https://github.com/nixon-pnt/TyshaClip/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">MIT License</a>
      <div class="land-footer-dot"></div>
      <span>Free · Local AI</span>
    </div>
    <div class="land-footer-copy">{t('land_footer_copy')}</div>
  </div>
</div>
""", unsafe_allow_html=True)


else:
    url = st.session_state.url_actual

    # ── Modal de confirmación "Nuevo Video" ──────────────────────────────
    if 'confirm_new_video' not in st.session_state:
        st.session_state.confirm_new_video = False

    if st.session_state.confirm_new_video:
        st.markdown(f"""
        <style>
        .modal-inline-wrap {{
            display: flex; justify-content: center;
            padding: 60px 16px 40px;
        }}
        .modal-inline-box {{
            background: #131315;
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 20px;
            padding: 36px 32px 28px;
            max-width: 400px; width: 100%;
            text-align: center;
            box-shadow: 0 32px 80px rgba(0,0,0,0.7), 0 0 0 1px rgba(255,255,255,0.04);
            animation: modalIn 0.18s ease;
        }}
        @keyframes modalIn {{ from {{ opacity:0; transform:scale(0.95) translateY(12px); }} to {{ opacity:1; transform:none; }} }}
        .modal-inline-icon {{ font-size: 40px; margin-bottom: 16px; }}
        .modal-inline-title {{ font-size: 18px; font-weight: 800; color: #e4e4e7; margin-bottom: 10px; letter-spacing: -0.03em; }}
        .modal-inline-body {{ font-size: 13px; color: #71717a; line-height: 1.6; margin-bottom: 4px; }}
        .modal-inline-body strong {{ color: #a1a1aa; font-weight: 600; }}
        </style>
        <div class="modal-inline-wrap">
          <div class="modal-inline-box">
            <div class="modal-inline-icon">⚠️</div>
            <div class="modal-inline-title">{t('modal_title')}</div>
            <div class="modal-inline-body">{t('modal_body')}</div>
          </div>
        </div>
        """, unsafe_allow_html=True)

        _g1, _g2, _g3, _g4, _g5 = st.columns([1, 1.4, 0.3, 1.4, 1])
        with _g2:
            st.markdown("<div class='btn-salir-wrap'>", unsafe_allow_html=True)
            if st.button(t('modal_confirm_btn'), key="modal_confirm", use_container_width=True):
                st.session_state.url_actual = ""; st.session_state.clips_detectados = []; st.session_state.energy_data = []; st.session_state.videos_procesados = {}; st.session_state.current_thumbnail = None; st.session_state.current_title = None; st.session_state.show_manual = False; st.session_state.duracion_total = 0; st.session_state['pistas_audio_detectadas'] = []; st.session_state['pista_audio_id_global'] = None; st.session_state.confirm_new_video = False; st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)
        with _g4:
            st.markdown("<div class='btn-quedar-wrap'>", unsafe_allow_html=True)
            if st.button(t('modal_cancel_btn'), key="modal_cancel", use_container_width=True):
                st.session_state.confirm_new_video = False; st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)

        st.stop()

    c_head, c_btn = st.columns([4, 1])
    with c_head: pass 
    with c_btn:
        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
        if st.session_state.clips_detectados or st.session_state.show_manual:
            if st.button(t('new_video')):
                st.session_state.confirm_new_video = True; st.rerun()

        if st.session_state.clips_detectados:
            st.session_state.show_manual = st.toggle(t('toggle_manual'), value=st.session_state.show_manual)
            
    if not st.session_state.show_manual:
        if not st.session_state.clips_detectados:

            # ── Flecha volver (solo en sección analizar, antes de clips) ────
            st.markdown("""
            <style>
            .back-arrow-btn {
                display: inline-flex; align-items: center; gap: 7px;
                padding: 7px 14px; border-radius: 50px;
                background: rgba(255,255,255,0.03);
                border: 1px solid rgba(255,255,255,0.07);
                color: #52525b; font-size: 12px; font-weight: 600;
                cursor: pointer; transition: all 0.15s;
                text-decoration: none; margin-bottom: 8px; letter-spacing: 0.3px;
            }
            .back-arrow-btn:hover { background: rgba(255,255,255,0.07); color: #a1a1aa; border-color: rgba(255,255,255,0.13); }
            .back-arrow-icon { font-size: 14px; line-height: 1; }
            </style>
            """, unsafe_allow_html=True)
            _back_col, _ = st.columns([1, 5])
            with _back_col:
                if st.button(t('back_btn'), key="back_btn_analizar"):
                    st.session_state.url_actual = ""; st.session_state.clips_detectados = []; st.session_state.energy_data = []; st.session_state.videos_procesados = {}; st.session_state.current_thumbnail = None; st.session_state.current_title = None; st.session_state.show_manual = False; st.session_state.duracion_total = 0; st.session_state['pistas_audio_detectadas'] = []; st.session_state['pista_audio_id_global'] = None; st.rerun()
                st.markdown("""
                <style>
                div[data-testid="stButton"]:has(button[data-testid*="back_btn_analizar"]) button {
                    background: rgba(255,255,255,0.03) !important;
                    border: 1px solid rgba(255,255,255,0.07) !important;
                    color: #52525b !important; box-shadow: none !important;
                    border-radius: 50px !important; font-size: 12px !important;
                    font-weight: 600 !important; letter-spacing: 0.3px !important;
                    padding: 6px 14px !important; width: auto !important;
                }
                div[data-testid="stButton"]:has(button[data-testid*="back_btn_analizar"]) button:hover {
                    background: rgba(255,255,255,0.07) !important;
                    color: #a1a1aa !important; border-color: rgba(255,255,255,0.13) !important;
                }
                </style>""", unsafe_allow_html=True)
            c_left_v6, c_center_v6, c_right_v6 = st.columns([0.15, 3, 0.15])
            with c_center_v6:

                # ── AUDIO TRACK SELECTOR (multi-idioma) ──────────────────────
                _pistas = st.session_state.get('pistas_audio_detectadas', [])
                _pista_id_elegida = None
                if not _pistas and not os.path.exists(url):
                    _pistas_tried_key = f"_pistas_tried_{url}"
                    if _pistas_tried_key not in st.session_state:
                        st.session_state[_pistas_tried_key] = True
                        try:
                            _pistas = detectar_pistas_audio(url)
                            if _pistas:
                                st.session_state['pistas_audio_detectadas'] = _pistas
                                print(f"[PISTAS-FALLBACK] Detectadas {len(_pistas)} pistas")
                        except Exception as _e_pistas:
                            print(f"[PISTAS-FALLBACK] Error: {_e_pistas}")
                if _pistas:
                    st.markdown(f"""<div class='pistas-warning-v6'><span style='font-size:18px;'>⚠️</span><span>{t('multi_audio_warning')}</span></div>""", unsafe_allow_html=True)
                    _labels = [p['label'] for p in _pistas]
                    _pista_sel = st.selectbox(t('audio_track_lbl'), options=_labels, index=0, help=t('audio_track_help'), key="pista_audio_sel")
                    _pista_id_elegida = next((p['format_id'] for p in _pistas if p['label'] == _pista_sel), None)
                    st.session_state['pista_audio_id_global'] = _pista_id_elegida
                else:
                    st.session_state['pista_audio_id_global'] = None

                # ── TITLE AREA — arriba del video ────────────────────────────
                _ai_t = t('ai_big_title')
                _ai_t_html = _ai_t.replace('IA', '<span style="color:#a855f7;">IA</span>').replace('AI', '<span style="color:#a855f7;">AI</span>')
                st.markdown(f"""
                <div class="v6-title-area">
                    <h3>{_ai_t_html}</h3>
                    <p>{t('ai_desc')}</p>
                </div>
                """, unsafe_allow_html=True)

                # ── VIDEO CARD — Apple Glassmorphism ─────────────────────────
                _dur_total = int(st.session_state.get('duracion_total', 0))
                _dur_str = f"{_dur_total // 3600}:{(_dur_total % 3600) // 60:02d}:{_dur_total % 60:02d}" if _dur_total >= 3600 else f"{_dur_total // 60}:{_dur_total % 60:02d}"
                _vid_title   = st.session_state.get('current_title', t('vid_detected_default'))
                _ch_initial  = _vid_title[0].upper() if _vid_title else "V"
                _thumb_src   = st.session_state.get('current_thumbnail', '')
                _lang_saved  = st.session_state.get('_v6_idioma_ui', 'Auto')
                _lang_flags  = {"Español":"🌐 Español","Inglés":"🇺🇸 English","Portugués":"🇧🇷 Português","Francés":"🇫🇷 Français","Italiano":"🇮🇹 Italiano","Alemán":"🇩🇪 Deutsch"}
                _lang_display = _lang_flags.get(_lang_saved, "🌐 Auto")

                if _thumb_src:
                    _vid_title_safe  = _html_escape.escape(_vid_title[:90])
                    _ch_initial_safe = _html_escape.escape(_ch_initial)
                    _dur_str_safe    = _html_escape.escape(_dur_str)
                    _lang_display_safe = _html_escape.escape(_lang_display)
                    st.markdown(f"""
                    <div class="video-wrap-v6">
                        <div class="video-glow-v6"></div>
                        <div class="video-glass-v6">
                            <div class="thumb-v6">
                                <img src="{_thumb_src}" alt="Portada" onerror="this.src=this.src.replace('maxresdefault','hqdefault');this.onerror=function(){{this.style.opacity='0.0'}};">
                                <span class="dur-badge-v6">{_dur_str_safe}</span>
                                <div class="vid-overlay-v6">
                                    <div style="flex:1;min-width:0;">
                                        <div class="vid-title-v6">{_vid_title_safe}</div>
                                        <div class="ch-row-v6">
                                            <span class="ch-avatar-v6">{_ch_initial_safe}</span>
                                            <span class="ch-name-v6">TyshaClip</span>
                                            <span class="ch-dot-v6"></span>
                                            <span class="vid-views-v6">{t('ready_analyze')}</span>
                                        </div>
                                    </div>
                                    <div class="lang-tag-v6">{_lang_display_safe}</div>
                                </div>
                            </div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                # ── CONFIG BAR — Idioma chips + Categoría en una sola pill ──
                st.markdown('<span id="v6-cfg-marker"></span>', unsafe_allow_html=True)
                with st.container(border=True):
                    cfg_c1, cfg_c2, cfg_c3 = st.columns([0.35, 2.6, 1.8])
                    with cfg_c1:
                        st.markdown('<div class="v6-cfg-label">⚙</div>', unsafe_allow_html=True)
                    with cfg_c2:
                        _lang_rapidos = t('lang_quick')
                        _lang_col, _lupa_col = st.columns([5, 0.6])
                        with _lang_col:
                            _lang_radio_sel = st.radio(t('lang_label'), _lang_rapidos, horizontal=True, label_visibility="collapsed", key="v6_lang_radio")
                        with _lupa_col:
                            if st.button("🔍", key="v6_lang_lupa", help=t('lang_search_help')):
                                st.session_state['_v6_lang_search_open'] = not st.session_state.get('_v6_lang_search_open', False)
                                st.rerun()
                        if st.session_state.get('_v6_lang_search_open', False):
                            _todos_idiomas = [
                                "Auto-detectar","Español","English","Português","Français","Deutsch",
                                "Italiano","日本語","한국어","中文","Arabic","Russian","Hindi",
                                "Dutch","Polish","Turkish","Swedish","Norwegian","Danish","Finnish",
                                "Romanian","Czech","Greek","Ukrainian","Vietnamese","Indonesian",
                                "Thai","Hebrew","Persian","Catalan","Croatian","Slovak","Bulgarian",
                                "Hungarian","Serbian","Malay","Tagalog","Swahili","Tamil","Korean"
                            ]
                            _lang_buscado = st.selectbox(t('lang_search_lbl'), _todos_idiomas, index=0, label_visibility="collapsed", key="v6_lang_search_sel")
                            idioma_video_ui = _lang_buscado
                        else:
                            _lang_map_rapido = t('lang_quick_map')
                            idioma_video_ui = _lang_map_rapido.get(_lang_radio_sel, "Auto")
                        st.session_state['_v6_idioma_ui'] = idioma_video_ui
                    with cfg_c3:
                        categoria_elegida = st.selectbox(t('cat_label'), options=t('cat_options'), index=None, placeholder="🎯 " + t('cat_placeholder'), key="v6_cat_sel", label_visibility="collapsed")
                mapa_idiomas_iso = {
                    "Auto":"auto","Español":"es","Inglés":"en","Portugués":"pt","Français":"fr",
                    "Français":"fr","Deutsch":"de","Italiano":"it","日本語":"ja","한국어":"ko",
                    "中文":"zh","Arabic":"ar","Russian":"ru","Hindi":"hi","Dutch":"nl",
                    "Polish":"pl","Turkish":"tr","Swedish":"sv","Norwegian":"no","Danish":"da",
                    "Finnish":"fi","Romanian":"ro","Czech":"cs","Greek":"el","Ukrainian":"uk",
                    "Vietnamese":"vi","Indonesian":"id","Thai":"th","Hebrew":"he","Persian":"fa",
                    "Catalan":"ca","Croatian":"hr","Slovak":"sk","Bulgarian":"bg","Hungarian":"hu",
                    "Serbian":"sr","Malay":"ms","Tagalog":"tl","Swahili":"sw","Tamil":"ta",
                    "Korean":"ko","Auto-detectar":"auto"
                }
                idioma_iso_seleccionado = mapa_idiomas_iso.get(idioma_video_ui, "auto")

                # ── DOS PANELES — Búsqueda + Rango ────────────────────────────
                pan_l, pan_r = st.columns(2, gap="medium")

                with pan_l:
                    with st.container(border=True):
                        st.markdown(f"""
                        <div class="panel-label-v6">
                            <span class="panel-dot-v6"></span> {t('smart_search')}
                            <span class="panel-tag-v6">{t('optional_tag')}</span>
                        </div>
                        """, unsafe_allow_html=True)
                        txt_busqueda = st.text_input("", placeholder=t('search_word_ph'), label_visibility="collapsed", key="v6_search_inp")
                        st.markdown(f"""<div class="search-hint-v6">{t('search_hint')}</div>""", unsafe_allow_html=True)
                        # spacer fijo para igualar altura con panel derecho
                        st.markdown("<div style='height:148px;'></div>", unsafe_allow_html=True)

                with pan_r:
                    with st.container(border=True):
                        max_dur = int(st.session_state.get('duracion_total') or 0)
                        _d_h  = max_dur // 3600
                        _d_m  = (max_dur % 3600) // 60
                        _d_s  = max_dur % 60
                        _dur_disp = f"{_d_h}:{_d_m:02d}:{_d_s:02d}" if _d_h > 0 else f"{_d_m}:{_d_s:02d}"

                        st.markdown(f"""
                        <div class="panel-label-v6"><span class="panel-dot-v6"></span> {t('analysis_range')}</div>
                        <div class="time-row-v6">
                            <span class="time-pill-v6">00:00</span>
                            <span class="time-arrow-v6">→</span>
                            <span class="time-pill-v6" id="v6-pill-end">{_dur_disp}</span>
                        </div>
                        """, unsafe_allow_html=True)

                        def sec_to_time_obj(sec):
                            h = min(23, sec // 3600); m = (sec % 3600) // 60; s = sec % 60
                            return dt_time(h, m, s)
                        t_min_sl = sec_to_time_obj(0)
                        t_max_sl = sec_to_time_obj(max(max_dur, 1))
                        rango_tiempo = st.slider("Rango de tiempo", t_min_sl, t_max_sl, (t_min_sl, t_max_sl), format="mm:ss", step=timedelta(seconds=1), label_visibility="collapsed", key="v6_rango_slider")
                        rango_sec_start = rango_tiempo[0].hour*3600 + rango_tiempo[0].minute*60 + rango_tiempo[0].second
                        rango_sec_end   = rango_tiempo[1].hour*3600 + rango_tiempo[1].minute*60 + rango_tiempo[1].second

                        # JS: iOS toggle + gray focus on search input
                        components.html("""<script>
(function(){
  var doc = window.parent.document;
  function fixToggle(){
    doc.querySelectorAll('[data-testid="stCheckbox"]').forEach(function(cb){
      var lbl = cb.querySelector('label p');
      if(lbl && lbl.textContent.indexOf('Saltar') !== -1){
        var box = cb.querySelector('[data-baseweb="checkbox"] > div:first-child');
        if(box && !box.getAttribute('data-ios')){
          box.setAttribute('data-ios','1');
          box.style.cssText='width:34px!important;min-width:34px!important;height:20px!important;border-radius:10px!important;background:rgba(255,255,255,0.10)!important;border:none!important;position:relative!important;display:block!important;transition:background .25s!important;box-shadow:none!important;flex-shrink:0!important;';
          var knob=doc.createElement('div');
          knob.style.cssText='position:absolute;width:14px;height:14px;border-radius:50%;background:rgba(255,255,255,0.4);top:3px;left:3px;transition:transform .25s,background .25s;pointer-events:none;';
          box.innerHTML=''; box.appendChild(knob);
          var inp=cb.querySelector('input[type="checkbox"]');
          function sync(){
            if(inp&&inp.checked){box.style.background='#a855f7';knob.style.transform='translateX(14px)';knob.style.background='#fff';}
            else{box.style.background='rgba(255,255,255,0.10)';knob.style.transform='';knob.style.background='rgba(255,255,255,0.4)';}
          }
          sync(); if(inp) inp.addEventListener('change', sync);
        }
      }
    });
  }
  fixToggle();
  // Inject shine border around analyze button
  function injectShine(){
    var btn = doc.querySelector('button[kind="secondary"]');
    if(!btn) btn = doc.querySelector('[data-testid="stButton"] button');
    if(btn && !btn.closest('.v6-btn-shine-wrap')){
      var parent = btn.parentElement;
      var wrap = doc.createElement('div');
      wrap.className = 'v6-btn-shine-wrap';
      wrap.style.cssText = 'position:relative;border-radius:10px;overflow:visible;';
      var mask = doc.createElement('div');
      mask.className = 'v6-shine-mask';
      var glow = doc.createElement('div');
      glow.className = 'v6-shine-glow';
      mask.appendChild(glow);
      parent.insertBefore(wrap, btn);
      wrap.appendChild(btn);
      wrap.appendChild(mask);
    }
  }
  // Gray focus on search input
  function fixSearchFocus(){
    var doc = window.parent.document;
    doc.querySelectorAll('input').forEach(function(inp){
      if(inp.placeholder && inp.placeholder.indexOf('Elon') !== -1 || inp.getAttribute('aria-label') === ''){
        inp.addEventListener('focus', function(){
          var wrapper = inp.closest('[data-baseweb="input"]');
          if(wrapper){ wrapper.style.cssText='border-color:rgba(255,255,255,0.22)!important;box-shadow:none!important;'; }
        });
        inp.addEventListener('blur', function(){
          var wrapper = inp.closest('[data-baseweb="input"]');
          if(wrapper){ wrapper.style.cssText=''; }
        });
      }
    });
  }
  setTimeout(fixSearchFocus, 1000);
  var obs=new MutationObserver(function(){ fixToggle(); fixSearchFocus(); });
  obs.observe(doc.body,{childList:true,subtree:true});
  setTimeout(function(){obs.disconnect();},60000);
})();
</script>""", height=0)
                        # Etiquetas de tiempo debajo del slider
                        _q1 = f"{(max_dur//4)//60}:{(max_dur//4)%60:02d}"
                        _q2 = f"{(max_dur//2)//60}:{(max_dur//2)%60:02d}"
                        _q3 = f"{(max_dur*3//4)//60}:{(max_dur*3//4)%60:02d}"
                        st.markdown(f"""<div class="tl-v6-labels" style="margin-top:-8px;">
                          <span>0:00</span><span>{_q1}</span><span>{_q2}</span><span>{_q3}</span><span>{_dur_disp}</span>
                        </div>""", unsafe_allow_html=True)

                        st.markdown('<div id="v6-skip-mark"></div>', unsafe_allow_html=True)
                        saltar = st.toggle(t('skip_intro_chk'), False, key="v6_skip_intro")
                        st.markdown(f'<span class="skip-hint-v6">{t("skip_hint")}</span>', unsafe_allow_html=True)

                # ── CTA — Analizar ────────────────────────────────────────────
                st.markdown('<div id="v6-cta-anchor"></div>', unsafe_allow_html=True)
                _cta_l, _cta_c, _cta_r = st.columns([1.3, 1.4, 1.3])
                with _cta_c:
                    st.markdown("<div class='btn-analizar-wrap'>", unsafe_allow_html=True)
                    _clicked_analyze = st.button(t('analyze_btn'), use_container_width=True, key="v6_analyze_btn")
                    st.markdown("</div>", unsafe_allow_html=True)

                if _clicked_analyze:
                    if not categoria_elegida: st.error(t('error_cat')); st.stop()

                    _sid = _get_session_fingerprint()
                    _permitido, _msg_rate = _registrar_request(_sid)
                    if not _permitido:
                        log_seguridad("RATE_LIMIT", _msg_rate)
                        st.warning(_msg_rate)
                        st.stop()
                    # Map English display name back to Spanish internal key
                    if st.session_state.language == 'en' and categoria_elegida:
                        _cat_en_to_es = TEXTOS['en'].get('cat_en_to_es', {})
                        categoria_elegida = _cat_en_to_es.get(categoria_elegida, categoria_elegida)
                    st.session_state.categoria_actual = categoria_elegida
                    st.session_state.idioma_iso_global = idioma_iso_seleccionado
                    try:
                        clips, energy = analizar_audio(url, saltar, categoria_elegida, txt_busqueda, rango_sec_start, rango_sec_end, idioma_iso=idioma_iso_seleccionado, idioma_nombre=idioma_video_ui, pista_audio_id=st.session_state.get('pista_audio_id_global'))
                        st.session_state.clips_detectados = clips
                        st.session_state.energy_data = energy
                        st.rerun()
                    except Exception as _err_analisis:
                        st.error(f"❌ Error durante el análisis: {_err_analisis}")
                        import traceback
                        print(f"❌ TRACEBACK ANALISIS:\n{traceback.format_exc()}")

        else:
            st.markdown("<div style='margin-top: 20px;'></div>", unsafe_allow_html=True)

            # ── BARRA PRINCIPAL HORIZONTAL (strip) ──────────────────────────
            st.markdown('<span id="cfg-strip-marker" style="display:none"></span>', unsafe_allow_html=True)

            # Strip labels HTML encima de los selectboxes
            st.markdown(f"""
            <div class='cfg-strip-wrap'>
                <div class='cfg-strip-block active'>
                    <div class='cfg-strip-label'>{t('strip_design')}</div>
                </div>
                <div class='cfg-strip-block'>
                    <div class='cfg-strip-label'>{t('strip_format')}</div>
                </div>
                <div class='cfg-strip-block'>
                    <div class='cfg-strip-label'>{t('strip_subs')}</div>
                </div>
                <div class='cfg-strip-block' style='flex:0.65;'>
                    <div class='cfg-strip-label'>{t('strip_size')}</div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            sc1, sc2, sc3, sc4 = st.columns([1, 1, 1, 0.65])
            with sc1:
                d_global = st.selectbox(t('strip_design'), options=get_allowed_layouts(), format_func=option_label, index=None, placeholder=t('select_placeholder'), key="global_design", label_visibility="collapsed")
                pass  # All features are free in the local edition.
                if d_global and "PiP" in d_global:
                    _cam_zona_labels_g = t('cam_options')
                    _cam_sel_g = st.selectbox(t('cam_label'), list(_cam_zona_labels_g.keys()), index=1, key="global_cam_zona", help=t('cam_help'))
                    cam_zona_global = _cam_zona_labels_g[_cam_sel_g]
                else:
                    cam_zona_global = None
            with sc2:
                f_global = st.selectbox(t('strip_format'), get_allowed_formats(), format_func=option_label, index=0, key="global_format", label_visibility="collapsed")
                pass  # All features are free in the local edition.
            with sc3:
                s_global = st.selectbox(t('strip_subs'), get_allowed_subtitle_styles(), format_func=option_label, index=min(2, len(get_allowed_subtitle_styles()) - 1), key="global_subs", label_visibility="collapsed")
                pass  # All features are free in the local edition.
            with sc4:
                # Pills S/M/L con session state
                _pill_g = st.radio(t('size_lbl'), ["S", "M", "L"], index=1, horizontal=True, key="global_tamano_sub", label_visibility="collapsed")
                tamano_sub_global = {"S": "Pequeño", "M": "Normal", "L": "Grande"}.get(_pill_g or "M", "Normal")

            # ── TOGGLES 2x2 ─────────────────────────────────────────────────
            tg1, tg2 = st.columns(2)
            with tg1:
                t_global = st.toggle(t('master_trans'), False, key="global_trans")
                t_global = t_global
            with tg2:
                chk_title_global = st.toggle(t('add_title_chk'), False, key="global_title_chk")

            # ── Defaults del estilo seleccionado ─────────────────────────────
            _def = SUB_DEFAULTS.get(s_global, SUB_DEFAULTS["🎵 TikTok"])
            _tiene_caja = s_global not in ["🎬 Cine", "🚫 Desactivado"]
            _key_box  = f"global_c_box_{s_global.replace(' ','_')}"
            _key_txt  = f"global_c_txt_{s_global.replace(' ','_')}"
            _key_font = f"global_font_{s_global.replace(' ','_')}"

            # ── Mapa de fuentes para CSS ──────────────────────────────────
            _FONT_CSS = {
                "The Bold Font":    "font-family:'Bangers','Impact',sans-serif;font-weight:400;letter-spacing:1px;",
                "Montserrat Black": "font-family:'Montserrat',sans-serif;font-weight:900;",
                "Roboto Bold":      "font-family:'Roboto',sans-serif;font-weight:700;",
                "Minecraft":        "font-family:'VT323','Courier New',monospace;font-weight:400;font-size:28px;letter-spacing:3px;",
                "Impact":           "font-family:'Bebas Neue','Impact',sans-serif;font-weight:400;letter-spacing:2px;",
                "Arial Black":      "font-family:'Arial Black','Arial',sans-serif;font-weight:900;",
            }

            # ── Color pickers + fuente (encima del preview) ───────────────
            _cp1, _cp2, _cp3 = st.columns([1, 1, 2])
            with _cp1:
                if _tiene_caja:
                    c_box_global = st.color_picker(t('lbl_box'), _def["box"], key=_key_box)
                    sin_caja_global = not st.toggle(t('show_box'), value=True, key=f"global_sin_caja_{s_global.replace(' ','_')}")
                else:
                    c_box_global = _def["box"]
                    sin_caja_global = True
                    st.markdown(f"<div style='font-size:10px;color:#52525b;margin-top:28px;'>{t('no_box')}</div>", unsafe_allow_html=True)
            with _cp2:
                c_txt_global = st.color_picker(t('lbl_text'), _def["txt"], key=_key_txt)
            with _cp3:
                _font_idx = FONTS_DISPONIBLES.index(_def["font"]) if _def["font"] in FONTS_DISPONIBLES else 0
                font_global = st.selectbox(t('lbl_font'), FONTS_DISPONIBLES, index=_font_idx, key=_key_font)

            _ff_css = _FONT_CSS.get(font_global, "font-family:'Impact',sans-serif;font-weight:900;")
            _box = c_box_global
            _txt = c_txt_global
            # Cuando sin_caja está activo, la preview no muestra fondo
            _prev_box_style = "transparent" if sin_caja_global else _box
            _prev_has_caja  = _tiene_caja and not sin_caja_global

            # ── DOS COLUMNAS: preview sub + preview diseño ───────────────────
            col_sub, col_dis = st.columns(2, gap="medium")

            with col_sub:
                st.markdown(f"<div class='cfg-micro-label'>{t('preview_sub_lbl')}</div>", unsafe_allow_html=True)

                # Construir preview content
                if s_global == "🚫 Desactivado":
                    _prev = f"<div style='color:#555;font-size:12px;letter-spacing:2px;font-weight:600;'>{t('prev_no_subs')}</div>"
                elif s_global == "Normal (Caja)":
                    _bg = f"background:{_prev_box_style};" if _prev_has_caja else "text-shadow:2px 2px 0 #000,-1px -1px 0 #000,1px -1px 0 #000,-1px 1px 0 #000;"
                    _br = "border-radius:5px;" if _prev_has_caja else ""
                    _pad = "padding:5px 16px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;'><span style='{_bg}{_br}{_pad}color:{_txt};display:inline-block;'>{t('prev_normal_box')}</span></div>"
                elif s_global == "🎵 TikTok":
                    _bg = f"background:{_prev_box_style};" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _br = "border-radius:4px;" if _prev_has_caja else ""
                    _pad = "padding:5px 14px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;'><span style='{_bg}{_br}{_pad}color:{_txt};display:inline-block;'>{t('prev_tiktok')}</span></div>"
                elif s_global == "🖤 Clean Box":
                    _bg = f"background:{_prev_box_style};box-shadow:0 4px 12px rgba(0,0,0,0.8);" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _br = "border-radius:6px;" if _prev_has_caja else ""
                    _pad = "padding:8px 20px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;'><span style='{_bg}{_br}{_pad}color:{_txt};display:inline-block;'>CLEAN BOX</span></div>"
                elif s_global == "🔥 Hormozi":
                    _bg = f"background:{_prev_box_style};border:2px solid {_txt};" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _br = "border-radius:3px;" if _prev_has_caja else ""
                    _pad = "padding:5px 14px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;'><span style='{_bg}{_br}{_pad}color:{_txt};display:inline-block;'>HORMOZI STYLE</span></div>"
                elif s_global == "⚡ Flash Ultra":
                    _bg1 = f"background:{_prev_box_style};" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _bg2 = f"background:{_prev_box_style};" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _br = "border-radius:4px;" if _prev_has_caja else ""
                    _pad = "padding:4px 10px;" if _prev_has_caja else "padding:4px 2px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;display:flex;gap:8px;align-items:center;justify-content:center;'><span style='{_bg1}{_br}{_pad}color:#FACC15;'>{t('prev_flash_word1')}</span><span style='{_bg2}{_br}{_pad}color:{_txt};'>VIRAL ⚡</span></div>"
                elif s_global == "💄 Beauty Box":
                    _bg = f"background:{_prev_box_style};border:2px solid {_txt};" if _prev_has_caja else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);"
                    _br = "border-radius:8px;" if _prev_has_caja else ""
                    _pad = "padding:5px 16px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;'><span style='{_bg}{_br}{_pad}color:{_txt};display:inline-block;'>BEAUTY HACKS</span></div>"
                elif s_global == "🎤 Karaoke Pro":
                    _bgk = f"background:{_prev_box_style};padding:8px 18px;border-radius:6px;" if _prev_has_caja else "padding:8px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;{_bgk}display:inline-flex;gap:8px;'><span style='color:{_txt};text-shadow:0 0 12px {_txt};'>{t('prev_karaoke_w1')}</span><span style='color:rgba(180,180,180,0.4);'>{t('prev_karaoke_w2')}</span><span style='color:rgba(180,180,180,0.4);'>{t('prev_karaoke_w3')}</span></div>"
                elif s_global == "🎬 Cine":
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;color:{_txt};text-shadow:2px 2px 6px rgba(0,0,0,0.95);border-bottom:2px solid rgba(255,255,255,0.2);padding:5px 20px;letter-spacing:4px;'>{t('prev_cinema')}</div>"
                elif s_global == "🟫 Minecraft":
                    _bg = f"background:{_prev_box_style};border:3px solid {_txt};" if _prev_has_caja else "text-shadow:3px 3px 0 #000,4px 4px 0 #000;"
                    _pad = "padding:5px 14px;" if _prev_has_caja else "padding:5px 4px;"
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;color:{_txt};{_bg}{_pad}letter-spacing:3px;display:inline-block;'>MINECRAFT</div>"
                else:
                    _prev = f"<div style='{_ff_css}font-size:24px;font-weight:800;text-transform:uppercase;color:{_txt};text-shadow:2px 2px 4px rgba(0,0,0,0.9);'>{s_global.split()[-1].upper()}</div>"

                _sub_label = s_global.replace("🚫 ","").replace("🎵 ","").replace("🖤 ","").replace("🔥 ","").replace("⚡ ","").replace("💄 ","").replace("🎤 ","").replace("🎬 ","").replace("🟫 ","")
                st.markdown(f"""
                <div style='border-radius:10px;overflow:hidden;position:relative;height:120px;display:flex;align-items:center;justify-content:center;border:1px solid rgba(255,255,255,0.06);background:linear-gradient(135deg,#0d0b14 0%,#150f20 50%,#0a0a0f 100%);'>
                    <div style='position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,0.015) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,0.015) 1px,transparent 1px);background-size:28px 28px;'></div>
                    <div style='position:absolute;top:7px;left:8px;font-size:8px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;color:#a855f7;background:rgba(168,85,247,0.10);border:1px solid rgba(168,85,247,0.2);padding:2px 7px;border-radius:4px;'>{_sub_label}</div>
                    <div style='position:relative;z-index:1;text-align:center;'>{_prev}</div>
                </div>
                """, unsafe_allow_html=True)

            with col_dis:
                st.markdown(f"<div class='cfg-micro-label'>{t('preview_format_lbl')}</div>", unsafe_allow_html=True)

                _fmt_map = {
                    "9:16 (TikTok/Reels)":    ("9:16", "REELS",   "1080×1920", "width:60px;height:100px;"),
                    "1:1 (Cuadrado/LinkedIn)": ("1:1",  "SQUARE",  "1080×1080", "width:80px;height:80px;"),
                    "4:5 (Vertical Corto)":    ("4:5",  "SHORT",   "1080×1350", "width:64px;height:80px;"),
                    "16:9 (Horizontal/YT)":    ("16:9", "YOUTUBE", "1920×1080", "width:100px;height:58px;"),
                }
                _fmt_ratio, _fmt_name, _fmt_res, _phone_style = _fmt_map.get(f_global, ("9:16","REELS","1080×1920","width:60px;height:100px;"))
                st.markdown(f"""
                <div style='border-radius:10px;position:relative;height:120px;display:flex;align-items:center;justify-content:center;background:rgba(168,85,247,0.05);border:1px solid rgba(168,85,247,0.12);overflow:hidden;'>
                    <div style='position:absolute;inset:0;background:radial-gradient(ellipse at center,rgba(168,85,247,0.08) 0%,transparent 70%);'></div>
                    <div style='{_phone_style}background:rgba(24,24,27,0.9);border-radius:8px;border:2px solid rgba(168,85,247,0.5);display:flex;align-items:flex-end;justify-content:center;padding-bottom:8px;box-shadow:0 0 24px rgba(168,85,247,0.2);position:relative;z-index:1;'>
                        <div style='font-size:7px;color:#a855f7;font-weight:700;text-align:center;letter-spacing:0.5px;line-height:1.5;'>{_fmt_ratio}<br>{_fmt_name}</div>
                    </div>
                    <div style='position:absolute;bottom:6px;right:10px;font-size:9px;color:#3f3f46;'>{_fmt_res}</div>
                </div>
                """, unsafe_allow_html=True)

                st.markdown(f"<div class='cfg-micro-label' style='margin-top:10px;'>{t('preview_design_lbl')}</div>", unsafe_allow_html=True)
                img_clip_map = {
                    "PiP (Face Overlay)": "PiPModo.png", "🕹️ PiP (Esquinas + Blur)": "PiPBlur.png",
                    "📱 Vertical (Tracking)": "Vertical.png", "📱 Vertical Pro (Bordes Negros)": "VerticalPro.png",
                    "⚔️ Podcast Split": "Podcast_Split.png", "🌫️ Podcast Blur": "Podcast_Blur.png",
                    "🎮 Gamer Split": "Gamer_Split.png", "📺 Horizontal": "Horizontal.png"
                }
                _fallback_img = "choose_layout_EN.png" if st.session_state.get("language") == "en" else "choose_layout_ES.png"
                if d_global and img_clip_map.get(d_global) and os.path.exists(img_clip_map.get(d_global)):
                    st.markdown(f"<div style='transform:scale(0.9);margin-top:4px;'>{img_to_html(img_clip_map.get(d_global))}</div>", unsafe_allow_html=True)
                elif os.path.exists(_fallback_img):
                    st.markdown(f"<div style='transform:scale(0.9);margin-top:4px;'>{img_to_html(_fallback_img)}</div>", unsafe_allow_html=True)

            # Variables de compatibilidad
            c_global = c_box_global
            con_subs_global = s_global != "🚫 Desactivado"
            estilo_global = s_global if con_subs_global else "🎵 TikTok"

            st.markdown("<div style='margin-top: 20px;'></div>", unsafe_allow_html=True)

            st.markdown(f"""
            <div style='text-align: center; margin-bottom: 8px;'>
                <h2 style='font-weight: 800; letter-spacing: -0.03em; font-size: 26px; margin-bottom: 4px;'>{t('results_title')}</h2>
                <p style='color: #52525b; font-size: 13px;'>{len(st.session_state.clips_detectados)} {t('clips_found')}</p>
            </div>
            """, unsafe_allow_html=True)
            st.markdown("<div style='margin-bottom: 24px;'></div>", unsafe_allow_html=True)

            for i, clip_data in enumerate(st.session_state.clips_detectados):
                num = i + 1
                ini = clip_data['start']
                fin = clip_data['end']
                es_custom = clip_data.get('is_custom', False)
                
                resultado_ia_guardado = clip_data.get('ai_titles', None) or ["🔥 Viral", "⚡ Epic", "Resumen", "#Viral", "Pico de energía."]
                # Garantizar al menos 5 elementos (Free plan puede dar lista vacía/corta)
                _defaults_ia = ["🔥 Viral", "⚡ Epic", "Resumen", "#Viral #Video", "Pico de energía detectado."]
                while len(resultado_ia_guardado) < 5:
                    resultado_ia_guardado.append(_defaults_ia[len(resultado_ia_guardado)])
                titulo_1, titulo_2, resumen_corto_ia = resultado_ia_guardado[0], resultado_ia_guardado[1], resultado_ia_guardado[2]
                hashtags_ia = resultado_ia_guardado[3]
                razon_viral = resultado_ia_guardado[4]

                with st.container():
                    st.markdown("<div class='clip-result-card'>", unsafe_allow_html=True)
                    # --- INSIGNIA INTELIGENTE ---
                    if es_custom:
                        st.markdown(f"""
                        <div class='clip-custom-badge'>
                            <span class='clip-custom-text'>{t('custom_clip_badge')} #{num}</span>
                        </div>
                        """, unsafe_allow_html=True)
                    else:
                        st.markdown(f"""
                        <div class='clip-header-badge'>
                            <span class='clip-num'>🔥 Clip #{num}</span>
                            <span class='clip-score'>Viral Score: {clip_data.get('score', 0):.1f}/10</span>
                        </div>
                        """, unsafe_allow_html=True)
                    
                    c_res_vid, c_res_ctx = st.columns([1.5, 1], gap="large")
                    
                    with c_res_vid:
                        mostrar_preview_youtube(url, ini, fin, clip_data=clip_data, formato=f_global)
                        # 🔴 NUEVO: MENSAJE UX DE VISTA PREVIA 🔴
                        st.markdown(f"<p style='color: #52525b; font-size: 11px; margin-top: 6px; font-style: italic; line-height: 1.4;'>{t('ux_preview_note')}</p>", unsafe_allow_html=True)
                    
                    with c_res_ctx:
                        # Escapar contenido generado por IA antes de inyectar en HTML (prevenir XSS)
                        _resumen_safe    = _html_escape.escape(str(resumen_corto_ia))
                        _razon_safe      = _html_escape.escape(str(razon_viral))
                        _dur_display     = int(fin - ini)
                        _rango_display   = f"{segundos_a_texto(ini)} — {segundos_a_texto(fin)}"
                        _t1_safe         = _html_escape.escape(str(titulo_1))
                        _t2_safe         = _html_escape.escape(str(titulo_2))

                        # Session state para título seleccionado
                        _sel_key = f"titulo_sel_{num}"
                        if _sel_key not in st.session_state:
                            st.session_state[_sel_key] = titulo_1

                        _sel = st.session_state[_sel_key]
                        _s1 = "background:rgba(168,85,247,.14);border:1.5px solid #a855f7;color:#c084fc;font-weight:600;" if _sel == titulo_1 else "background:rgba(255,255,255,0.03);border:1.5px solid rgba(255,255,255,.07);color:rgba(255,255,255,.45);"
                        _s2 = "background:rgba(168,85,247,.14);border:1.5px solid #a855f7;color:#c084fc;font-weight:600;" if _sel == titulo_2 else "background:rgba(255,255,255,0.03);border:1.5px solid rgba(255,255,255,.07);color:rgba(255,255,255,.45);"
                        _dot1 = "●" if _sel == titulo_1 else "○"
                        _dot2 = "●" if _sel == titulo_2 else "○"

                        st.markdown(f"""
                        <div style="margin-bottom:8px;">
                            <div style="font-size:11px;font-weight:700;color:#71717a;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:10px;">{t('select_title')}</div>
                        </div>""", unsafe_allow_html=True)

                        _w1 = "titulo-sel-wrap titulo-sel-activo" if _sel == titulo_1 else "titulo-sel-wrap"
                        _w2 = "titulo-sel-wrap titulo-sel-activo" if _sel == titulo_2 else "titulo-sel-wrap"

                        st.markdown(f"<div class='{_w1}'>", unsafe_allow_html=True)
                        _btn_t1 = st.button(f"{'●' if _sel == titulo_1 else '○'}  {_t1_safe}", key=f"t1_{num}", use_container_width=True)
                        st.markdown("</div>", unsafe_allow_html=True)
                        st.markdown(f"<div class='{_w2}'>", unsafe_allow_html=True)
                        _btn_t2 = st.button(f"{'●' if _sel == titulo_2 else '○'}  {_t2_safe}", key=f"t2_{num}", use_container_width=True)
                        st.markdown("</div>", unsafe_allow_html=True)
                        if _btn_t1:
                            st.session_state[_sel_key] = titulo_1
                            st.rerun()
                        if _btn_t2:
                            st.session_state[_sel_key] = titulo_2
                            st.rerun()

                        opcion_elegida = st.session_state[_sel_key]

                        # Razón viral — construir HTML expandible fuera del f-string
                        _razon_corta = _razon_safe[:100] + "..." if len(_razon_safe) > 100 else _razon_safe
                        _es_larga = len(_razon_safe) > 100
                        _vr_id = f"vr{num}"
                        if _es_larga:
                            _see_more_txt = t("see_more")
                            _see_less_txt = t("see_less")
                            _viral_html = (
                                f'<span id="{_vr_id}s" style="color:#a1a1aa;font-size:13px;line-height:1.5;display:block;">{_razon_corta}</span>'
                                f'<span id="{_vr_id}f" style="color:#a1a1aa;font-size:13px;line-height:1.5;display:none;">{_razon_safe}</span>'
                                f'<button id="{_vr_id}b" style="background:none;border:none;color:#71717a;font-size:11px;cursor:pointer;padding:4px 0 0;display:block;">{_see_more_txt}</button>'
                                f'<script>'
                                f'(function(){{'
                                f'  var btn = document.getElementById("{_vr_id}b");'
                                f'  if(btn) btn.addEventListener("click", function(){{'
                                f'    var s = document.getElementById("{_vr_id}s");'
                                f'    var f = document.getElementById("{_vr_id}f");'
                                f'    var b = document.getElementById("{_vr_id}b");'
                                f'    if(f.style.display==="none"){{'
                                f'      f.style.display="block"; s.style.display="none"; b.textContent="{_see_less_txt}";'
                                f'    }} else {{'
                                f'      f.style.display="none"; s.style.display="block"; b.textContent="{_see_more_txt}";'
                                f'    }}'
                                f'  }});'
                                f'}})();'
                                f'</script>'
                            )
                        else:
                            _viral_html = f'<span style="color:#a1a1aa;font-size:13px;line-height:1.5;display:block;">{_razon_safe}</span>'

                        html_card = f"""
                        <div class="context-box">
                            <div class="context-title" style="display: flex; align-items: center; gap: 8px;">📊 <span>{t('clip_data_title').replace('📊 ', '')}</span></div>
                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 10px;">
                                <div style="background: rgba(255,255,255,0.03); border-radius: 10px; padding: 10px 14px;">
                                    <div style="font-size: 10px; color: #52525b; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 3px;">{t('lbl_duration')}</div>
                                    <div style="font-size: 16px; font-weight: 700; color: #e4e4e7;">{_dur_display}s</div>
                                </div>
                                <div style="background: rgba(255,255,255,0.03); border-radius: 10px; padding: 10px 14px;">
                                    <div style="font-size: 10px; color: #52525b; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 3px;">{t('lbl_range')}</div>
                                    <div style="font-size: 14px; font-weight: 600; color: #e4e4e7;">{_rango_display}</div>
                                </div>
                            </div>
                            <div class="context-quote" style="margin-top: 14px; font-size: 13px; border-color: rgba(124,58,237,0.2);">{_resumen_safe}</div>
                            <div class="viral-badge">
                                <span style="font-weight:800;color:#fcd34d;font-size:12px;text-transform:uppercase;letter-spacing:0.5px;">{t('viral_reason')}</span>
                                <div style="margin-top:6px;">{_viral_html}</div>
                            </div>
                        </div>"""
                        st.markdown(html_card, unsafe_allow_html=True)
                        
                        # Hashtags section — escapar contenido generado por IA
                        _hashtags_safe = _html_escape.escape(str(hashtags_ia))
                        st.markdown(f"""
                        <div class="hashtag-section">
                            <div class="hashtag-label">🏷️ Hashtags</div>
                            <div class="hashtag-text">{_hashtags_safe}</div>
                        </div>
                        """, unsafe_allow_html=True)

                        st.markdown("<div style='margin-top: 14px;'></div>", unsafe_allow_html=True)
                        titulo_para_video = opcion_elegida.replace("🔥", "").replace("⚡", "").strip()
                        
                        c_btn_fast, c_btn_hq = st.columns(2)
                        
                        with c_btn_fast:
                            st.markdown("<div class='btn-fast-wrap'>", unsafe_allow_html=True)
                            key_proc = f"proc_o_{num}"
                            btn_ph_gold = st.empty()
                            if key_proc not in st.session_state.videos_procesados:
                                if btn_ph_gold.button(f"⚡ {t('btn_gen_fast').replace('⚡ ', '')}", key=f"btn_o_{num}", use_container_width=True):
                                    if not d_global: st.error(t('error_design'))
                                    elif _active_renders['count'] >= SECURITY_CONFIG['MAX_CONCURRENT_RENDERS']:
                                        st.warning(t('server_busy'))
                                    else:
                                        _ph_proc = st.empty()
                                        _barra_procesando(_ph_proc, t('proc_generic'))
                                        inicio_render()
                                        try:
                                            # 🥇 GOLD: incluso en el tier Oro, descargar HD (1080p, mejor FPS)
                                            # y comprimir más suave (CRF 19 en lugar de 23). Free sigue 720p/CRF 23.
                                            _full_quality_render = True
                                            _ca_alta_fast = _full_quality_render
                                            _crf_fast = 19 if _full_quality_render else 23
                                            v = descargar_inteligente(url, calidad_alta=_ca_alta_fast, start=ini, end=fin, pista_audio_id=st.session_state.get('pista_audio_id_global'))
                                            if v:
                                                _titulo_limpio = re.sub(r'[^\w\s-]', '', titulo_para_video).strip()[:40]
                                                nm = f"Clip_{num}_{_titulo_limpio}.mp4" if _titulo_limpio else f"Clip_{num}.mp4"
                                                nm = nm.replace(" ", "_")
                                                f = procesar_clip_final(v, ini, fin, nm, con_subs_global, estilo_global, d_global, f_global, t_global, highlight_hex="#FACC15", calidad_crf=_crf_fast, preset_velocidad="ultrafast", titulo_superior=titulo_para_video, usar_titulo_superior=chk_title_global, idioma_iso=st.session_state.get('idioma_iso_global', 'es'), c_box=c_box_global, c_txt=c_txt_global, font_sub=font_global, tamano_sub=tamano_sub_global, sin_caja=sin_caja_global, cam_zona=cam_zona_global)
                                                if f: 
                                                    st.session_state.videos_procesados[key_proc] = (f, nm)
                                                    st.rerun()
                                        finally:
                                            _ph_proc.empty()
                                            fin_render()
                            if key_proc in st.session_state.videos_procesados and os.path.exists(st.session_state.videos_procesados[key_proc][0]):
                                path, name = st.session_state.videos_procesados[key_proc]
                                # ── Registrar video en panel (solo si es nuevo) ──
                                try:
                                    _vids_reg = st.session_state.get("videos_creados", [])
                                    if not any(_vr["ruta"] == path for _vr in _vids_reg):
                                        _registrar_video_creado(path, name, 0, f_global)
                                except Exception:
                                    pass
                                with open(path, "rb") as file:
                                    btn_ph_gold.download_button(t('download_mp4'), file, name, mime="video/mp4", key=f"down_o_{num}", use_container_width=True)
                            st.markdown("</div>", unsafe_allow_html=True)  # close btn-fast-wrap

                        with c_btn_hq:
                            st.markdown("<div class='btn-hq-wrap'>", unsafe_allow_html=True)
                            key_proc_d = f"proc_d_{num}"
                            btn_ph_diam = st.empty()
                            if key_proc_d not in st.session_state.videos_procesados:
                                if btn_ph_diam.button(t('btn_gen_hq'), key=f"btn_d_{num}", use_container_width=True):
                                    if not d_global: st.error(t('error_design'))
                                    elif _active_renders['count'] >= SECURITY_CONFIG['MAX_CONCURRENT_RENDERS']:
                                        st.warning(t('server_busy'))
                                    else:
                                        _crf_efectivo = 17
                                        _ph_proc_d = st.empty()
                                        _barra_procesando(_ph_proc_d, t('proc_hd'))
                                        inicio_render()
                                        try:
                                            v = descargar_inteligente(url, calidad_alta=True, start=ini, end=fin, pista_audio_id=st.session_state.get('pista_audio_id_global'))
                                            if v: 
                                                _titulo_limpio_d = re.sub(r'[^\w\s-]', '', titulo_para_video).strip()[:40]
                                                nm = f"Clip_{num}_{_titulo_limpio_d}_HD.mp4" if _titulo_limpio_d else f"Clip_{num}_HD.mp4"
                                                nm = nm.replace(" ", "_")
                                                f = procesar_clip_final(v, ini, fin, nm, con_subs_global, estilo_global, d_global, f_global, t_global, highlight_hex="#FACC15", calidad_crf=_crf_efectivo, preset_velocidad="ultrafast", titulo_superior=titulo_para_video, usar_titulo_superior=chk_title_global, idioma_iso=st.session_state.get('idioma_iso_global', 'es'), c_box=c_box_global, c_txt=c_txt_global, font_sub=font_global, tamano_sub=tamano_sub_global, sin_caja=sin_caja_global)
                                                if f: 
                                                    st.session_state.videos_procesados[key_proc_d] = (f, nm)
                                                    st.rerun()
                                        finally:
                                            _ph_proc_d.empty()
                                            fin_render()
                            if key_proc_d in st.session_state.videos_procesados and os.path.exists(st.session_state.videos_procesados[key_proc_d][0]):
                                path, name = st.session_state.videos_procesados[key_proc_d]
                                # ── Registrar video en panel (solo si es nuevo) ──
                                try:
                                    _vids_reg = st.session_state.get("videos_creados", [])
                                    if not any(_vr["ruta"] == path for _vr in _vids_reg):
                                        _registrar_video_creado(path, name, 0, f_global)
                                except Exception:
                                    pass
                                with open(path, "rb") as file:
                                    btn_ph_diam.download_button(t('download_mp4'), file, name, mime="video/mp4", key=f"down_d_{num}", use_container_width=True)
                            st.markdown("</div>", unsafe_allow_html=True)  # close btn-hq-wrap
                                    
                st.markdown("</div>", unsafe_allow_html=True)  # close clip-result-card
                st.markdown("<div style='margin-bottom: 16px;'></div>", unsafe_allow_html=True)

    else:
        c_top_left, c_top_right = st.columns([1.5, 1], gap="large")
        with c_top_left:
            st.markdown(f"<div class='panel-section-label' style='margin-bottom: 12px; font-size: 13px;'>⏱️ {t('times').replace('⏱️ ', '')}</div>", unsafe_allow_html=True)
            ct1, ct2, ct3 = st.columns([1, 1, 1]) 
            with ct1: tin = st.text_input(t('start'), "0:00")
            with ct2: tout = st.text_input(t('end'), "0:10")
            sin = convertir_a_segundos(tin)
            sout = convertir_a_segundos(tout)
            st.markdown(f"<div style='margin-top: 12px; color: #52525b; font-size: 13px; font-weight: 500; line-height: 1.5;'>{t('manual_desc')}</div>", unsafe_allow_html=True)
            
        with c_top_right:
            st.markdown(f"<div class='panel-section-label' style='margin-bottom: 12px; font-size: 13px;'>🎛️ {t('config').replace('🎛️ ', '')}</div>", unsafe_allow_html=True)
            cd1, cd2 = st.columns(2)
            with cd1:
                modo_diseno = st.selectbox(t('design'), options=get_allowed_layouts(), format_func=option_label, index=None, placeholder=t('design_placeholder'))
                pass  # All features are free in the local edition.
                if modo_diseno and "PiP" in modo_diseno:
                    _cam_zona_labels_m = t('cam_options')
                    _cam_sel_m = st.selectbox(t('cam_label'), list(_cam_zona_labels_m.keys()), index=1, key="man_cam_zona", help=t('cam_help'))
                    cam_zona_man = _cam_zona_labels_m[_cam_sel_m]
                else:
                    cam_zona_man = None
                formato_man = st.selectbox(t('format_lbl'), get_allowed_formats(), format_func=option_label, index=0)
                pass  # All features are free in the local edition.
                chk_title_man = st.toggle(t('add_title_chk'), False)
                txt_title_man = st.text_input(t('title_manual'), "POV: TyshaClip") if chk_title_man else ""

            with cd2:
                opcion_subs = st.selectbox(t('subs'), get_allowed_subtitle_styles(), format_func=option_label, index=min(2, len(get_allowed_subtitle_styles()) - 1))
                pass  # All features are free in the local edition.
                _def_m = SUB_DEFAULTS.get(opcion_subs, SUB_DEFAULTS["🎵 TikTok"])
                _tiene_caja_m = opcion_subs not in ["🎬 Cine", "🚫 Desactivado"]
                _km_box  = f"man_c_box_{opcion_subs.replace(' ','_')}"
                _km_txt  = f"man_c_txt_{opcion_subs.replace(' ','_')}"
                _km_font = f"man_font_{opcion_subs.replace(' ','_')}"

                # Mini preview inmediato (usa defaults del estilo)
                with st.expander(t('adv_subs_opts')):
                    _mc1, _mc2 = st.columns(2)
                    with _mc1:
                        if _tiene_caja_m:
                            c_box_man = st.color_picker(t('lbl_box_color'), _def_m["box"], key=_km_box)
                            sin_caja_man = not st.toggle(t('show_box'), value=True, key=f"man_sin_caja_{opcion_subs.replace(' ','_')}")
                        else:
                            st.markdown(f"<div style='font-size:11px;color:#666;padding-top:28px;'>{t('no_box')}</div>", unsafe_allow_html=True)
                            c_box_man = _def_m["box"]
                            sin_caja_man = True
                    with _mc2:
                        c_txt_man = st.color_picker(t('lbl_text'), _def_m["txt"], key=_km_txt)
                    _font_idx_m = FONTS_DISPONIBLES.index(_def_m["font"]) if _def_m["font"] in FONTS_DISPONIBLES else 0
                    font_man = st.selectbox(t('lbl_font'), FONTS_DISPONIBLES, index=_font_idx_m, key=_km_font)

                color_sub = c_box_man  # legado

                # Mini preview — mapa CSS igual que panel global
                _FONT_CSS_M = {
                    "The Bold Font":    "font-family:'Bangers','Impact',sans-serif;font-weight:400;letter-spacing:1px;",
                    "Montserrat Black": "font-family:'Montserrat',sans-serif;font-weight:900;",
                    "Roboto Bold":      "font-family:'Roboto',sans-serif;font-weight:700;",
                    "Minecraft":        "font-family:'VT323','Courier New',monospace;font-weight:400;font-size:18px;letter-spacing:3px;",
                    "Impact":           "font-family:'Bebas Neue','Impact',sans-serif;font-weight:400;letter-spacing:2px;",
                    "Arial Black":      "font-family:'Arial Black','Arial',sans-serif;font-weight:900;",
                }
                _ffc_m = _FONT_CSS_M.get(font_man, "font-family:'Impact',sans-serif;font-weight:900;")
                _has_caja_m = _tiene_caja_m and not sin_caja_man
                _box_m = c_box_man if _has_caja_m else "transparent"
                st.markdown("<div style='font-size:11px;font-weight:700;color:#71717a;text-transform:uppercase;letter-spacing:1.5px;margin-top:10px;margin-bottom:6px;'>👁️ Vista Previa</div>", unsafe_allow_html=True)
                _prev_m = "<div style='background:linear-gradient(180deg,#1a1a2e 0%,#000 100%);border-radius:14px;height:100px;display:flex;align-items:center;justify-content:center;overflow:hidden;border:1px solid rgba(255,255,255,0.08);box-shadow:inset 0 0 30px rgba(0,0,0,0.5);'>"
                if opcion_subs == "🚫 Desactivado":
                    _prev_m += f"<span style='color:#3f3f46;font-size:13px;letter-spacing:2px;font-weight:600;text-transform:uppercase;'>{t('prev_no_subs')}</span>"
                elif opcion_subs == "Normal (Caja)":
                    _sty = f"background:{_box_m};border-radius:5px;padding:6px 18px;" if _has_caja_m else "text-shadow:2px 2px 0 #000,-1px -1px 0 #000,1px -1px 0 #000,-1px 1px 0 #000;padding:6px 4px;"
                    _prev_m += f"<span style='{_sty}color:{c_txt_man};{_ffc_m}font-size:22px;text-transform:uppercase;display:inline-block;'>{t('prev_normal_box')}</span>"
                elif opcion_subs == "🎵 TikTok":
                    _sty = f"background:{_box_m};border-radius:4px;padding:6px 16px;" if _has_caja_m else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);padding:6px 4px;"
                    _prev_m += f"<span style='{_sty}color:{c_txt_man};{_ffc_m}font-size:22px;text-transform:uppercase;display:inline-block;'>{t('prev_tiktok')}</span>"
                elif opcion_subs == "🖤 Clean Box":
                    _sty = f"background:{_box_m};border-radius:6px;padding:7px 20px;box-shadow:0 2px 10px rgba(0,0,0,0.7);" if _has_caja_m else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);padding:7px 4px;"
                    _prev_m += f"<span style='{_sty}color:{c_txt_man};{_ffc_m}font-size:22px;text-transform:uppercase;display:inline-block;'>CLEAN BOX</span>"
                elif opcion_subs == "🔥 Hormozi":
                    _sty = f"background:{_box_m};border:2px solid {c_txt_man};border-radius:3px;padding:6px 16px;" if _has_caja_m else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);padding:6px 4px;"
                    _prev_m += f"<span style='{_sty}color:{c_txt_man};{_ffc_m}font-size:22px;text-transform:uppercase;display:inline-block;'>HORMOZI STYLE</span>"
                elif opcion_subs == "⚡ Flash Ultra":
                    _sty = f"background:{_box_m};border-radius:4px;padding:5px 12px;" if _has_caja_m else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);padding:5px 2px;"
                    _prev_m += f"<span style='display:flex;gap:7px;align-items:center;'><span style='{_ffc_m}{_sty}color:#FACC15;font-size:20px;text-transform:uppercase;'>{t('prev_flash_word1')}</span><span style='{_ffc_m}{_sty}color:{c_txt_man};font-size:20px;text-transform:uppercase;'>VIRAL ⚡</span></span>"
                elif opcion_subs == "💄 Beauty Box":
                    _sty = f"background:{_box_m};border:2px solid {c_txt_man};border-radius:8px;padding:6px 18px;" if _has_caja_m else "text-shadow:2px 2px 4px rgba(0,0,0,0.95);padding:6px 4px;"
                    _prev_m += f"<span style='{_sty}color:{c_txt_man};{_ffc_m}font-size:20px;text-transform:uppercase;display:inline-block;'>BEAUTY HACKS</span>"
                elif opcion_subs == "🎤 Karaoke Pro":
                    _sty = f"background:{_box_m};padding:7px 18px;border-radius:6px;" if _has_caja_m else "padding:7px 4px;"
                    _prev_m += f"<span style='{_sty}{_ffc_m}font-size:20px;display:flex;gap:8px;text-transform:uppercase;'><span style='color:{c_txt_man};animation:karaokeGlow 1.5s infinite;'>{t('prev_karaoke_w1')}</span><span style='color:rgba(180,180,180,0.4);'>{t('prev_karaoke_w2')}</span><span style='color:rgba(180,180,180,0.4);'>{t('prev_karaoke_w3')}</span></span>"
                elif opcion_subs == "🎬 Cine":
                    _prev_m += f"<span style='{_ffc_m}font-size:20px;color:{c_txt_man};text-shadow:2px 2px 6px rgba(0,0,0,0.95);border-bottom:2px solid rgba(255,255,255,0.15);padding:5px 20px;letter-spacing:4px;text-transform:uppercase;'>{t('prev_cinema')}</span>"
                elif opcion_subs == "🟫 Minecraft":
                    _sty = f"background:{_box_m};border:3px solid {c_txt_man};" if _has_caja_m else "text-shadow:3px 3px 0 #000,4px 4px 0 #000;"
                    _prev_m += f"<span style='{_ffc_m}font-size:22px;color:{c_txt_man};{_sty}padding:5px 14px;letter-spacing:3px;text-transform:uppercase;'>MINECRAFT</span>"
                else:
                    _prev_m += f"<span style='background:{c_box_man};color:{c_txt_man};padding:6px 16px;border-radius:4px;{_ffc_m}font-size:20px;text-transform:uppercase;'>{opcion_subs.split()[-1].upper()}</span>"
                _prev_m += "</div>"
                st.markdown(_prev_m, unsafe_allow_html=True)

            _pill_m = st.radio(t('size_lbl'), ["S", "M", "L"], index=1, horizontal=True, key="man_tamano_sub", label_visibility="collapsed")
            tamano_sub_man = {"S": "Pequeño", "M": "Normal", "L": "Grande"}.get(_pill_m or "M", "Normal")

            con_subs = opcion_subs != "🚫 Desactivado"
            estilo = opcion_subs if con_subs else "🎵 TikTok"
            traducir = st.toggle(t('trans'), False)
            traducir = traducir

        st.markdown("<br>", unsafe_allow_html=True)

        c_main_left, c_main_right = st.columns([1.5, 1], gap="large")

        # ── Contar clips manuales ya generados en esta sesión ──────────────
        _claves_manual = [k for k in st.session_state.videos_procesados if k.startswith("proc_manual_")]
        _clips_manuales_hechos = len({k.replace("_o","").replace("_d","") for k in _claves_manual})
        MAX_CLIPS_MANUAL = float("inf")

        with c_main_left:
            mostrar_preview_youtube(url, sin, sout, formato=formato_man)

            # ── Aviso duración si excede 45s ─────────────────────────────
            _dur_manual = sout - sin
            if _dur_manual > MAX_DURACION_CLIP_SEG:
                st.warning(t('clip_duration_warn').format(dur=int(_dur_manual), max=MAX_DURACION_CLIP_SEG))

            # ── Aviso límite de clips manuales ──────────────────────────
            if _clips_manuales_hechos >= MAX_CLIPS_MANUAL:
                st.error(t('clip_limit_error').format(max=MAX_CLIPS_MANUAL))

            st.markdown("<br><br>", unsafe_allow_html=True)

            cols_botones = st.columns(2) 
            
            with cols_botones[0]:
                key_proc = f"proc_manual_o"
                btn_ph_gold_m = st.empty()
                if key_proc not in st.session_state.videos_procesados:
                    _limite_manual_alcanzado = _clips_manuales_hechos >= MAX_CLIPS_MANUAL
                    if btn_ph_gold_m.button(t('btn_fast'), key="btn_m_o", use_container_width=True, disabled=_limite_manual_alcanzado):
                        if not modo_diseno: st.error(t('error_design'))
                        elif _active_renders['count'] >= SECURITY_CONFIG['MAX_CONCURRENT_RENDERS']:
                            st.warning(t('server_busy'))
                        else:
                            _ph_proc_mg = st.empty()
                            _barra_procesando(_ph_proc_mg, t('proc_fast'))
                            inicio_render()
                            try:
                                # 🥇 GOLD: tier Oro descarga HD (1080p) y comprime más suave (CRF 19)
                                _full_quality_render_m = True
                                _ca_alta_fast_m = _full_quality_render_m
                                _crf_fast_m = 19 if _full_quality_render_m else 23
                                v = descargar_inteligente(url, calidad_alta=_ca_alta_fast_m, start=sin, end=sout, pista_audio_id=st.session_state.get('pista_audio_id_global'))
                                if v:
                                    _nm_man = re.sub(r'[^\w\s-]', '', txt_title_man).strip()[:40].replace(" ", "_") if txt_title_man else ""
                                    _nm_fast = f"Manual_{_nm_man}.mp4" if _nm_man else "Clip_Manual.mp4"
                                    f = procesar_clip_final(v, sin, sout, _nm_fast, con_subs, estilo, modo_diseno, formato_man, traducir, highlight_hex="#FACC15", calidad_crf=_crf_fast_m, preset_velocidad="ultrafast", titulo_superior=txt_title_man, usar_titulo_superior=chk_title_man, idioma_iso=st.session_state.get('idioma_iso_global', 'es'), c_box=c_box_man, c_txt=c_txt_man, font_sub=font_man, tamano_sub=tamano_sub_man, sin_caja=sin_caja_man, cam_zona=cam_zona_man)
                                    if f: 
                                        st.session_state.videos_procesados[key_proc] = (f, _nm_fast)
                                        st.rerun()
                            finally:
                                _ph_proc_mg.empty()
                                fin_render()
                if key_proc in st.session_state.videos_procesados and os.path.exists(st.session_state.videos_procesados[key_proc][0]):
                    path, name = st.session_state.videos_procesados[key_proc]
                    # ── Registrar video en panel (solo si es nuevo) ──
                    try:
                        _vids_reg = st.session_state.get("videos_creados", [])
                        if not any(_vr["ruta"] == path for _vr in _vids_reg):
                            _registrar_video_creado(path, name, 0, formato_man)
                    except Exception:
                        pass
                    with open(path, "rb") as file:
                        btn_ph_gold_m.download_button(t('download_mp4'), file, name, mime="video/mp4", key="down_m_o", use_container_width=True)
            
            with cols_botones[1]: 
                key_proc_d = f"proc_manual_d"
                btn_ph_diam_m = st.empty()
                if key_proc_d not in st.session_state.videos_procesados:
                    _limite_manual_alcanzado = _clips_manuales_hechos >= MAX_CLIPS_MANUAL
                    if btn_ph_diam_m.button(t('btn_hq'), key="btn_m_d", use_container_width=True, disabled=_limite_manual_alcanzado):
                        if not modo_diseno: st.error(t('error_design'))
                        elif _active_renders['count'] >= SECURITY_CONFIG['MAX_CONCURRENT_RENDERS']:
                            st.warning(t('server_busy'))
                        else:
                            _crf_efectivo_m = 17
                            _ph_proc_md = st.empty()
                            _barra_procesando(_ph_proc_md, t('proc_diam'))
                            inicio_render()
                            try:
                                v = descargar_inteligente(url, calidad_alta=True, start=sin, end=sout, pista_audio_id=st.session_state.get('pista_audio_id_global'))
                                if v:
                                    _nm_man_d = re.sub(r'[^\w\s-]', '', txt_title_man).strip()[:40].replace(" ", "_") if txt_title_man else ""
                                    _nm_diam = f"Manual_{_nm_man_d}_HD.mp4" if _nm_man_d else "Clip_Manual_HD.mp4"
                                    f = procesar_clip_final(v, sin, sout, _nm_diam, con_subs, estilo, modo_diseno, formato_man, traducir, highlight_hex="#FACC15", calidad_crf=_crf_efectivo_m, preset_velocidad="ultrafast", titulo_superior=txt_title_man, usar_titulo_superior=chk_title_man, idioma_iso=st.session_state.get('idioma_iso_global', 'es'), c_box=c_box_man, c_txt=c_txt_man, font_sub=font_man, tamano_sub=tamano_sub_man, sin_caja=sin_caja_man, cam_zona=cam_zona_man)
                                    if f: 
                                        st.session_state.videos_procesados[key_proc_d] = (f, _nm_diam)
                                        st.rerun()
                            finally:
                                _ph_proc_md.empty()
                                fin_render()
                if key_proc_d in st.session_state.videos_procesados and os.path.exists(st.session_state.videos_procesados[key_proc_d][0]):
                    path, name = st.session_state.videos_procesados[key_proc_d]
                    # ── Registrar video en panel (solo si es nuevo) ──
                    try:
                        _vids_reg = st.session_state.get("videos_creados", [])
                        if not any(_vr["ruta"] == path for _vr in _vids_reg):
                            _registrar_video_creado(path, name, 0, formato_man)
                    except Exception:
                        pass
                    with open(path, "rb") as file:
                        btn_ph_diam_m.download_button(t('download_mp4'), file, name, mime="video/mp4", key="down_m_d", use_container_width=True)
        
        with c_main_right:
            mapa_imagenes = {
                "PiP (Face Overlay)": "PiPModo.png", "🕹️ PiP (Esquinas + Blur)": "PiPBlur.png",
                "📱 Vertical (Tracking)": "Vertical.png", "📱 Vertical Pro (Bordes Negros)": "VerticalPro.png",
                "⚔️ Podcast Split": "Podcast_Split.png", "🌫️ Podcast Blur": "Podcast_Blur.png",
                "🎮 Gamer Split": "Gamer_Split.png", "📺 Horizontal": "Horizontal.png"
            }
            _fallback_img2 = "choose_layout_EN.png" if st.session_state.get("language") == "en" else "choose_layout_ES.png"
            if modo_diseno and os.path.exists(mapa_imagenes.get(modo_diseno, "")):
                st.markdown(f"<div style='text-align: center;'>{img_to_html(mapa_imagenes.get(modo_diseno))}</div>", unsafe_allow_html=True)
            elif os.path.exists(_fallback_img2):
                st.markdown(f"<div style='transform: scale(0.9); margin-top: 10px;'>{img_to_html(_fallback_img2)}</div>", unsafe_allow_html=True)

# ── Panel flotante de Videos Creados ──────────────────────────────
render_panel_videos()
