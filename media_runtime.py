"""Portable FFmpeg encoding with a tested CPU fallback."""

from __future__ import annotations

from functools import lru_cache
import logging
import os
from pathlib import Path
import subprocess

logger = logging.getLogger(__name__)
HARDWARE_ENCODERS = ("h264_nvenc", "h264_amf", "h264_qsv", "h264_videotoolbox")


def encoder_params(encoder: str, quality: int = 23, preset: str = "veryfast") -> list[str]:
    quality = max(0, min(51, int(quality)))
    if encoder == "h264_nvenc":
        return ["-c:v", encoder, "-preset", "p2" if quality >= 23 else "p4",
                "-rc", "vbr", "-cq", str(quality), "-b:v", "0"]
    if encoder == "h264_amf":
        return ["-c:v", encoder, "-quality", "speed", "-qp_i", str(quality), "-qp_p", str(quality)]
    if encoder == "h264_qsv":
        return ["-c:v", encoder, "-preset", "veryfast", "-global_quality", str(quality)]
    if encoder == "h264_videotoolbox":
        # VideoToolbox uses a bitrate target; its quality scale is not x264 CRF.
        return ["-c:v", encoder, "-b:v", "8M"]
    return ["-c:v", "libx264", "-preset", preset, "-crf", str(quality)]


def detect_video_encoder(ffmpeg_bin: str) -> str:
    preference = os.environ.get("CLIP_VIDEO_ENCODER", "auto").strip().lower()
    if preference in {"cpu", "libx264"}:
        return "libx264"
    if preference != "auto" and preference not in HARDWARE_ENCODERS:
        raise ValueError("CLIP_VIDEO_ENCODER debe ser auto, cpu o un encoder H.264 compatible.")
    return _detect_cached(str(ffmpeg_bin), preference)


@lru_cache(maxsize=12)
def _detect_cached(ffmpeg_bin: str, preference: str) -> str:
    candidates = HARDWARE_ENCODERS if preference == "auto" else (preference,)
    try:
        encoders = subprocess.run([ffmpeg_bin, "-hide_banner", "-encoders"],
                                  capture_output=True, text=True, timeout=10)
        for candidate in candidates:
            if candidate not in encoders.stdout:
                continue
            probe = [ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                     "color=black:s=320x240:r=25:d=0.2", "-frames:v", "1", "-pix_fmt", "yuv420p"]
            probe += encoder_params(candidate) + ["-f", "null", "-"]
            result = subprocess.run(probe, capture_output=True, timeout=15)
            if result.returncode == 0:
                return candidate
    except (OSError, subprocess.SubprocessError):
        logger.warning("No se pudo comprobar aceleración de video; se usará CPU.")
    return "libx264"


def _hardware_codec(command: list[str]) -> str | None:
    for index, value in enumerate(command[:-1]):
        if value in ("-c:v", "-codec:v", "-vcodec") and command[index + 1] in HARDWARE_ENCODERS:
            return command[index + 1]
    return None


def _cpu_command(command: list[str]) -> list[str]:
    """Change only the single output encoder, retaining filters/audio/timing."""
    last_input = max((i + 2 for i, arg in enumerate(command[:-1]) if arg == "-i"), default=1)
    prefix = list(command[:last_input])
    output_args = command[last_input:-1]
    quality = 23
    hardware_options = {"-preset", "-rc", "-gpu", "-quality", "-qp_p", "-qp_b",
                        "-profile:v", "-level", "-level:v"}
    quality_options = {"-cq", "-qp_i", "-q:v", "-global_quality", "-crf"}
    index = 0
    while index < len(output_args):
        arg = output_args[index]
        if arg in {"-c:v", "-codec:v", "-vcodec"} | hardware_options | quality_options:
            if index + 1 >= len(output_args):
                raise ValueError(f"Falta un valor para {arg}.")
            if arg in quality_options:
                try:
                    quality = max(0, min(51, int(float(output_args[index + 1]))))
                except ValueError:
                    pass
            index += 2
        elif arg == "-b:v" and index + 1 < len(output_args) and output_args[index + 1] == "0":
            index += 2
        else:
            prefix.append(arg)
            index += 1
    return prefix + encoder_params("libx264", quality) + [command[-1]]


def _usable_output(command: list[str], cwd=None) -> bool:
    output = command[-1]
    if output in {"-", "pipe:1"}:
        return True
    path = Path(output)
    if cwd and not path.is_absolute():
        path = Path(cwd) / path
    return path.is_file() and path.stat().st_size > 0


def run_ffmpeg(command, **kwargs):
    """Run one file-producing FFmpeg command; retry a failed GPU encode on CPU.

    The command must name its single output file last and include ``-y`` for
    safe retry. Errors propagate instead of marking partial files as success.
    """
    args = [os.fspath(part) for part in command]
    if len(args) < 3:
        raise ValueError("Se necesita un comando FFmpeg con archivo de salida.")
    if kwargs.get("shell"):
        raise ValueError("FFmpeg debe ejecutarse sin shell.")
    options = dict(kwargs)
    options.pop("check", None)
    if not options.get("capture_output"):
        options.setdefault("stderr", subprocess.PIPE)
    try:
        result = subprocess.run(args, **options)
    except subprocess.TimeoutExpired as exc:
        if not _hardware_codec(args):
            raise RuntimeError("FFmpeg excedió el tiempo permitido.") from exc
        result = subprocess.CompletedProcess(args, -1, stderr=b"Tiempo de GPU agotado")
    if result.returncode == 0 and _usable_output(args, options.get("cwd")):
        return result
    if _hardware_codec(args):
        if "-y" not in args:
            raise RuntimeError("FFmpeg falló; el reintento por CPU requiere -y.")
        logger.warning("Falló el encoder de GPU. Reintentando video con CPU.")
        args = _cpu_command(args)
        try:
            result = subprocess.run(args, **options)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("FFmpeg CPU excedió el tiempo permitido.") from exc
        if result.returncode == 0 and _usable_output(args, options.get("cwd")):
            return result
    detail = result.stderr or "No se produjo un archivo de video válido."
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", errors="replace")
    raise RuntimeError(f"FFmpeg no pudo crear el video: {detail[-1500:]}")
