# TyshaClip · Clips de video con IA local

**Free to download and use · MIT license · No paid tiers, accounts or subscriptions.**

The app opens in **English** by default. Use the **ES / EN** switch to change languages. Download this repository using **Code → Download ZIP**, extract it, run `INSTALAR.bat` once, then `INICIAR.bat`. Use `INICIAR_CPU.bat` to run without GPU acceleration. Installation requires Internet and may download several GB of tools and models.

Todas las opciones de diseño, subtítulos y calidad están disponibles gratis. No hay planes Oro/Diamante, pagos Stripe ni conexión a Supabase. Se conservan límites técnicos de tamaño/duración/concurrencia para controlar el consumo de recursos; no se desbloquean pagando.

Aplicación de escritorio mediante el navegador para encontrar momentos de un video, recortarlos, cambiar el formato y generar subtítulos. Procesa audio con **Whisper local**, genera texto con **Ollama** y renderiza con **FFmpeg**.

**Funciona sin una tarjeta NVIDIA.** La configuración inicial usa CPU para Whisper; FFmpeg detecta aceleración compatible y tiene respaldo por CPU. No necesitas claves de Azure, OpenAI, Supabase ni cuentas de pago.

## Inicio rápido en Windows

1. Descarga este repositorio como ZIP y **extrae todos los archivos**, o clónalo con Git.
2. Haz doble clic en **`INSTALAR.bat`**. Necesita Internet. Instala las herramientas que faltan, crea un entorno Python separado y descarga los modelos. Las descargas pueden ocupar varios GB y tardar bastante.
3. Cuando termine correctamente, haz doble clic en **`INICIAR.bat`**.
4. Abre **http://127.0.0.1:8501** si el navegador no se abre automáticamente.
5. Sube un video local o introduce una URL compatible. Selecciona el intervalo, diseño y subtítulos y descarga el clip resultante.

Para usar CPU de forma explícita, abre **`INICIAR_CPU.bat`**. Conserva la ventana de la aplicación abierta mientras trabajas; ciérrala o pulsa `Ctrl+C` para detenerla.

El instalador se puede ejecutar de nuevo. Conserva tu archivo `.env`. Puede aparecer una confirmación de Windows al instalar herramientas del sistema. No cambia permanentemente la política de ejecución de PowerShell.

## Qué incluye

- Interfaz Streamlit con carga de videos y descarga de clips.
- Detección de momentos candidatos mediante audio y transcripción.
- Diseños verticales, horizontales, podcast, pantalla dividida y seguimiento de caras.
- Subtítulos con estilos y traducción de voz a subtítulos **en inglés**, cuando se activa la tarea de traducción de Whisper.
- Títulos y metadatos generados con el modelo local de Ollama.
- Uso local sin inicio de sesión, créditos, suscripciones, correo ni almacenamiento en la nube.

La selección de momentos y los textos son sugerencias de IA; revisa el resultado antes de publicarlo. Esta edición está pensada para una persona en su propio equipo y escucha solamente en `127.0.0.1`.

## Requisitos

| Componente | Uso | Instalación |
| --- | --- | --- |
| Windows 10 22H2 / Windows 11, x64 | Plataforma del instalador | Sistema operativo |
| Python **3.11 de 64 bits** | Aplicación y bibliotecas | Automática mediante WinGet |
| FFmpeg y FFprobe, con `libx264` y filtro `subtitles`/libass | Audio, cortes, subtítulos y video | Automática mediante WinGet |
| faster-whisper + CTranslate2 | Transcripción Whisper local | Automática en `.venv` |
| Modelo Whisper `small` | Reconocimiento multilingüe | Descarga inicial; caché `.cache/whisper` |
| Ollama y modelo `gemma3:1b` | Títulos y análisis de texto | Instalación y descarga inicial |
| Node.js LTS y yt-dlp | Descarga desde sitios compatibles y JavaScript de YouTube | Automática |
| Streamlit, MediaPipe, OpenCV, librosa y demás bibliotecas | Interfaz, seguimiento y análisis | `requirements.txt` |

Como orientación práctica, se recomiendan **16 GB de RAM** y **15–25 GB libres**, además del espacio para videos y clips. Un equipo con 8 GB puede necesitar `WHISPER_MODEL=base` o `tiny`, videos cortos y menos procesos. Estas cifras son orientativas, no resultados de una medición de rendimiento.

Whisper no requiere PyTorch en esta edición: se usa **faster-whisper/CTranslate2**. El proyecto mantiene MediaPipe en una versión con `mp.solutions`, que usa el seguimiento existente.

## Equipos con y sin GPU

| Equipo | Transcripción | Render de video |
| --- | --- | --- |
| Sin GPU dedicada | CPU `int8` | CPU `libx264` |
| NVIDIA GeForce/RTX compatible | CPU por defecto; CUDA opcional | NVENC si supera la prueba de funcionamiento |
| AMD / Intel | CPU para Whisper | Encoder compatible si está disponible; CPU como respaldo |
| macOS / Linux | Instalación manual, sin garantía de validación en este proyecto | Detección según FFmpeg y hardware |

Para probar Whisper con NVIDIA, cambia `CLIP_DEVICE=auto` en `.env`. Necesitas un controlador compatible, **CUDA 12/cuBLAS y cuDNN 9** compatibles con CTranslate2 y accesibles al proceso. El instalador básico no instala esos componentes. Tener una RTX o instalar el CUDA Toolkit por sí solo no garantiza que todas las bibliotecas estén disponibles. Si la carga o transcripción por GPU falla, se reintenta por CPU. Consulta los [requisitos oficiales de faster-whisper](https://github.com/SYSTRAN/faster-whisper#gpu).

La aceleración de Ollama es independiente de la de Whisper y FFmpeg. Ollama selecciona su hardware compatible; consulta su [documentación de GPU](https://docs.ollama.com/gpu). El modo CPU de esta aplicación también solicita inferencia por CPU a Ollama.

## Configuración

El instalador crea `.env` a partir de [`.env.example`](.env.example). Reinicia la aplicación después de editarlo. Las variables ya establecidas en el entorno tienen prioridad.

```dotenv
CLIP_DEVICE=cpu
CLIP_VIDEO_ENCODER=auto
WHISPER_MODEL=small
OLLAMA_MODEL=gemma3:1b
OLLAMA_HOST=http://127.0.0.1:11434
```

- `CLIP_DEVICE`: `cpu`, `auto` o `cuda`. La opción CUDA conserva respaldo por CPU.
- `CLIP_VIDEO_ENCODER`: `auto` o `cpu`; consulta `.env.example` para opciones avanzadas.
- `WHISPER_MODEL`: `tiny`, `base`, `small`, `medium`, etc. Los modelos grandes necesitan más recursos.
- `OLLAMA_MODEL`: nombre de un modelo **local** instalado en Ollama. Descárgalo previamente con `ollama pull NOMBRE`.
- `OLLAMA_HOST`: servidor Ollama en el propio equipo; se rechazan servidores remotos.

No se incluye ni se necesita `secrets.toml`. `.env`, modelos, registros y videos se excluyen mediante `.gitignore`.

## Instalación manual

Instala Python 3.11, [FFmpeg](https://ffmpeg.org/download.html), [Ollama](https://ollama.com/download) y [Node.js](https://nodejs.org/). Comprueba que `ffmpeg`, `ffprobe` y `node` estén en `PATH`.

Desde la carpeta del proyecto, en PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env  # Solo si todavía no existe .env
ollama pull gemma3:1b
.\.venv\Scripts\python.exe scripts\doctor.py
.\.venv\Scripts\python.exe -m streamlit run Clip.py --server.address 127.0.0.1
```

Ollama debe estar ejecutándose. Si no lo está, inicia su aplicación o ejecuta `ollama serve` en otra terminal. Whisper descarga su modelo en el primer uso si no está en la caché.

En Linux/macOS, el equivalente es `python3.11 -m venv .venv`, usar `.venv/bin/python` y el gestor de paquetes del sistema para FFmpeg/Node. El instalador `.bat` es exclusivo de Windows. La disponibilidad de MediaPipe/CTranslate2 depende del sistema y arquitectura; esta preparación no certifica esos entornos.

## Internet, privacidad y archivos

Whisper y Ollama procesan el contenido en el equipo. **Local no significa que toda la interfaz sea desconectada**: instalar herramientas/modelos, descargar videos, ver miniaturas/reproductores externos y cargar fuentes web puede usar Internet. Una vez descargados los modelos, el procesamiento de un archivo local no requiere una API de IA de pago.

Las descargas de plataformas dependen de sus cambios y restricciones. No todos los videos estarán disponibles. Si una URL falla, puedes usar un archivo local que tengas derecho a procesar. No compartas cookies de tu navegador ni credenciales en el repositorio. Consulta las [dependencias de yt-dlp](https://github.com/yt-dlp/yt-dlp#dependencies).

Los archivos temporales se guardan en `cache_videos/` y los clips terminados y su historial en `outputs/`. Puedes descargar los resultados desde la aplicación. Los modelos de Ollama se almacenan en la ubicación administrada por Ollama, fuera del repositorio.

## Solución de problemas

- **No existe WinGet:** instala o actualiza “Instalador de aplicación” de Microsoft, o usa la instalación manual.
- **La instalación falla:** conserva el mensaje de error, corrige el componente indicado y vuelve a ejecutar `INSTALAR.bat`. No se da por terminada una instalación fallida.
- **No se encuentra FFmpeg/FFprobe:** vuelve a abrir la aplicación después de instalarlos; verifica ambos comandos en una terminal nueva.
- **CUDA, cuDNN o memoria de GPU:** inicia con `INICIAR_CPU.bat`. Puedes reducir el modelo Whisper a `base`.
- **Ollama no responde o el modelo no existe:** abre Ollama y ejecuta `ollama pull gemma3:1b`. Revisa `.env` si cambiaste el modelo.
- **Procesamiento lento:** en CPU es normal que videos largos tarden; usa un rango menor, modelo más pequeño y resolución moderada.
- **Fuentes distintas a las vistas en la interfaz:** instala las fuentes opcionales que uses o selecciona una fuente del sistema. No se redistribuye Arial ni otras fuentes propietarias.
- **Puerto ocupado:** cierra otra instancia de la aplicación o elige otro puerto al ejecutar Streamlit manualmente.

Diagnóstico desde la raíz: `.\.venv\Scripts\python.exe scripts\doctor.py`.

## Estructura y desarrollo

```text
Clip.py                 Interfaz y procesamiento de clips
local_ai.py             Whisper y Ollama locales
media_runtime.py        Selección de encoder y respaldo por CPU
requirements.txt        Bibliotecas Python
INSTALAR.bat            Instalación inicial
INICIAR.bat             Inicio normal
INICIAR_CPU.bat         Inicio por CPU
scripts/                Instalador, diagnóstico y revisión de publicación
tests/                  Pruebas sin descargar modelos
docs/                   Guía de publicación y notas de la copia
```

Ejecuta `python -m unittest discover -s tests -v` y `python scripts/check_publication.py`. Las pruebas de adaptadores usan simulaciones: no sustituyen una prueba con videos reales y modelos instalados. GitHub Actions ejecuta comprobaciones sin descargar modelos.

## Publicación y licencia

Publica **el contenido de esta carpeta**, siguiendo [la guía de GitHub](docs/PUBLICAR_EN_GITHUB.md). El código original, configuraciones privadas, backend de servicios en la nube, copias antiguas y cachés no forman parte de esta edición local. Consulta [los cambios de preparación](docs/PREPARACION.md).

Código bajo [licencia MIT](LICENSE). Las herramientas, modelos, fuentes y recursos de terceros conservan sus propias licencias; consulta [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). En particular, Gemma 3 tiene condiciones propias y no adquiere la licencia MIT de este repositorio.
