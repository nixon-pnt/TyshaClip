# TyshaClip

**Free video clipping with local AI. No paid tiers, subscriptions, accounts, or paid API keys.**

TyshaClip helps you find moments in videos, create clips, reframe them for social media, and add subtitles. It runs in your browser on your computer, using **faster-whisper**, **Ollama**, and **FFmpeg**.

The interface opens in **English**. Use **ES / EN** to change languages. All layouts, subtitle styles, translation, AI titles, and quality options are free. There are no Gold or Diamond plans. Technical limits on file size, duration, and concurrent processing remain to manage resources; they are not payment restrictions.

## Download and run

1. [Download the source ZIP](https://github.com/nixon-pnt/TyshaClip/archive/refs/heads/main.zip), or select **Code → Download ZIP**.
2. **Extract all files** before running anything.
3. Double-click **`INSTALAR.bat`** to install tools, create a separate Python environment, and download models. Internet is required; downloads may take several minutes and use several GB.
4. After successful installation, double-click **`INICIAR.bat`**.
5. Open **http://127.0.0.1:8501** if the browser does not open automatically.
6. Upload a local video or enter a supported URL, choose your settings, generate a clip, and download it.

Use **`INICIAR_CPU.bat`** to force CPU processing. Keep the application window open while working; close it or press `Ctrl+C` to stop.

The launcher names are Spanish: `INSTALAR` means **install**, and `INICIAR` means **start**. Installation console messages may also be Spanish. The installer can be rerun and preserves your `.env`. Windows may request administrator approval for system tools. It does not permanently change PowerShell's execution policy.

## Features

- Video uploads and supported URL downloads through yt-dlp.
- Candidate clip detection using audio energy and speech transcription.
- Vertical, horizontal, square, podcast, split-screen, and face-tracking layouts.
- Multiple subtitle styles and optional speech translation **into English** through Whisper.
- Local titles and metadata through Ollama.
- Finished clips and history stored in `outputs/`.
- No cloud login, credit system, payment processing, email service, or cloud storage integration.

AI suggestions can contain errors. Review generated text, timestamps, and clips before publishing.

## Requirements

| Component | Purpose | Setup |
| --- | --- | --- |
| Windows 10 22H2 or Windows 11, x64 | Installer platform | Operating system |
| Python **3.11, 64-bit** | Application runtime | WinGet if missing |
| FFmpeg and FFprobe with `libx264` and `subtitles`/libass | Media rendering | WinGet if missing |
| faster-whisper and CTranslate2 | Speech recognition | Installed in `.venv` |
| Whisper `small` | Multilingual transcription | Downloaded to `.cache/whisper` |
| Ollama and `gemma3:1b` | Local text generation | Installed/downloaded during setup |
| Node.js LTS and yt-dlp | Video downloads and YouTube JavaScript support | Installed during setup |
| Streamlit, MediaPipe, OpenCV, librosa and other libraries | Interface and analysis | `requirements.txt` |

As practical guidance, allow **16 GB RAM and 15–25 GB free disk space**, plus your videos. These are estimates, not measured minimum requirements. On an 8 GB machine, try Whisper `base` or `tiny`, short videos, and moderate resolutions.

This edition uses faster-whisper/CTranslate2 rather than PyTorch. MediaPipe is pinned to retain the `mp.solutions` interface used by face tracking.

## CPU and GPU support

**An NVIDIA GPU is not required.** Whisper defaults to CPU `int8`. FFmpeg tests available hardware encoders and falls back to CPU `libx264` if necessary.

| Hardware | Speech | Video |
| --- | --- | --- |
| CPU only | CPU `int8` | `libx264` |
| Compatible NVIDIA GPU | Optional CUDA | NVENC when available |
| AMD or Intel | CPU for Whisper | Compatible encoder when available, otherwise CPU |
| macOS/Linux | Manual installation; not fully validated here | Depends on hardware and FFmpeg |

Set `CLIP_DEVICE=auto` to try CUDA. Compatible CUDA 12/cuBLAS and cuDNN 9 libraries must be available to CTranslate2; the basic installer does not install them. A GPU alone does not guarantee a working CUDA configuration. Failed GPU model loading or transcription is retried on CPU. See [faster-whisper requirements](https://github.com/SYSTRAN/faster-whisper#gpu).

Ollama manages its own hardware support. `CLIP_DEVICE=cpu` also requests CPU inference from Ollama. See [Ollama GPU documentation](https://docs.ollama.com/gpu).

## Configuration

The installer creates `.env` from [`.env.example`](.env.example) only if it does not exist. Restart after editing it. Existing environment variables take precedence.

```dotenv
CLIP_DEVICE=cpu
CLIP_VIDEO_ENCODER=auto
WHISPER_MODEL=small
WHISPER_CACHE=.cache/whisper
OLLAMA_MODEL=gemma3:1b
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_TIMEOUT=180
```

- `CLIP_DEVICE`: `cpu`, `auto`, or `cuda`, with CPU fallback.
- `CLIP_VIDEO_ENCODER`: `auto`, `cpu`, or a supported H.264 encoder identifier.
- `WHISPER_MODEL`: `tiny`, `base`, `small`, `medium`, or another supported model.
- `OLLAMA_MODEL`: an installed local model; download alternatives with `ollama pull MODEL_NAME`.
- `OLLAMA_HOST`: a loopback HTTP address on this computer. Remote hosts and redirects are rejected.

No `secrets.toml` or paid credentials are required. `.env`, logs, models, caches, and generated videos are excluded from Git.

## Manual installation

Install Python 3.11, [FFmpeg](https://ffmpeg.org/download.html), [Ollama](https://ollama.com/download), and [Node.js](https://nodejs.org/). Ensure `ffmpeg`, `ffprobe`, and `node` are on `PATH`.

From the project folder in PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# Only if .env does not already exist:
Copy-Item .env.example .env
ollama pull gemma3:1b
.\.venv\Scripts\python.exe scripts\doctor.py
.\.venv\Scripts\python.exe -m streamlit run Clip.py --server.address 127.0.0.1
```

Open Ollama or run `ollama serve` in another terminal. Whisper downloads its model on first use if it is not cached.

Advanced installer flags on `scripts/install.ps1`: `-SkipModels`, `-SkipOllama`, and `-SkipNode`. Missing optional components limit the corresponding features and are reported.

On Linux/macOS, use `python3.11 -m venv .venv`, `.venv/bin/python`, and your package manager for FFmpeg/Node. The `.bat` installer is Windows-only. MediaPipe/CTranslate2 availability varies by platform and architecture; these environments have not been certified here.

## Privacy and network access

Whisper and Ollama process content locally. The distribution does not contain the original owner's API keys, Supabase project, Stripe checkout, Clerk login, Azure services, or YouTube account credentials.

Local does not mean zero Internet use: tools/models, video downloads, thumbnails, embedded players, and repository links can require network access. Ollama uses a **local API without paid keys**. The app listens on `127.0.0.1` and is intended for personal use, not public server hosting.

Platforms may restrict downloads or change requirements. If a URL fails, upload a local file you have permission to process. Never commit browser cookies or credentials.

Temporary files use `cache_videos/`; completed clips and history use `outputs/`. Ollama stores its models outside this repository in its own managed location.

## Troubleshooting

- **Missing WinGet:** install/update Microsoft's App Installer, or use manual setup.
- **Installation error:** resolve the reported component error and rerun `INSTALAR.bat`.
- **FFmpeg/FFprobe missing:** reopen the app and check both commands in a fresh terminal.
- **CUDA/cuDNN or GPU memory error:** use `INICIAR_CPU.bat` and a smaller Whisper model.
- **Ollama unavailable:** open Ollama, run `ollama pull gemma3:1b`, and check `.env`.
- **Slow processing:** use shorter inputs, smaller models, and moderate resolutions.
- **Different subtitle fonts:** install your selected optional fonts or use system fonts. Proprietary fonts such as Arial are not redistributed.
- **Port busy:** stop another instance or choose a different Streamlit port manually.

Diagnostics: `.\.venv\Scripts\python.exe scripts\doctor.py` from the project root.

## Project and validation

`Clip.py` contains the interface and pipeline; `local_ai.py` handles Whisper/Ollama; `media_runtime.py` handles encoding and CPU fallback. `scripts/` contains installation and diagnostics; `tests/` contains tests without model downloads. Additional preparation notes in `docs/` are in Spanish.

```powershell
python -m unittest discover -s tests -v
python scripts/check_publication.py
```

Tests cover adapters, GPU recovery, output path restrictions, free feature access, and English landing translation keys. GitHub Actions checks syntax, tests, and publication files without downloading models.

A real synthetic CPU render was tested. Full installation, real model transcription, every layout, and every GPU have **not** been tested end to end. Static translation checks do not replace a complete visual review. Some technical errors and diagnostic messages still use Spanish.

## License

Code is available under the [MIT License](LICENSE). Dependencies, models, fonts, and third-party assets retain their own terms. Gemma 3 has separate model terms and does not inherit this repository's MIT license. See [third-party notices](THIRD_PARTY_NOTICES.md).
