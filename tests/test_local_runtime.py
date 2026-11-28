"""Offline runtime tests. No models, GPU, network or application login required."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_ai
import media_runtime


class WhisperTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.audio = Path(self.directory.name) / "sample.wav"
        self.audio.write_bytes(b"placeholder; inference is mocked")
        self.environment = patch.dict(os.environ, {"CLIP_DEVICE": "cpu", "WHISPER_MODEL": "small"})
        self.environment.start()
        local_ai._MODEL = local_ai._MODEL_KEY = None
        local_ai._CUDA_FAILED = False

    def tearDown(self):
        self.environment.stop()
        self.directory.cleanup()
        local_ai._MODEL = local_ai._MODEL_KEY = None
        local_ai._CUDA_FAILED = False

    def test_cpu_int8_model_is_cached_and_auto_language_normalized(self):
        model = Mock()
        model.transcribe.side_effect = lambda *args, **kwargs: (iter(["segment"]), None)
        constructor = Mock(return_value=model)
        with patch.dict(sys.modules, {"faster_whisper": SimpleNamespace(WhisperModel=constructor)}):
            self.assertEqual(local_ai.transcribe_audio(self.audio), ["segment"])
            self.assertEqual(local_ai.transcribe_audio(self.audio, task="translate"), ["segment"])
        constructor.assert_called_once()
        self.assertEqual(constructor.call_args.kwargs["device"], "cpu")
        self.assertEqual(constructor.call_args.kwargs["compute_type"], "int8")
        self.assertEqual(model.transcribe.call_args.kwargs["task"], "translate")
        self.assertIsNone(model.transcribe.call_args.kwargs["language"])

    def test_cuda_lazy_failure_discards_partial_result_and_retries_cpu(self):
        def broken_segments():
            yield "incomplete GPU result"
            raise RuntimeError("CUDA library missing during inference")
        gpu, cpu = Mock(), Mock()
        gpu.transcribe.return_value = (broken_segments(), None)
        cpu.transcribe.side_effect = lambda *args, **kwargs: (iter(["complete CPU result"]), None)
        with patch.dict(os.environ, {"CLIP_DEVICE": "cuda"}), patch.object(
            local_ai, "_load_model", side_effect=lambda device: gpu if device == "cuda" else cpu
        ) as load:
            self.assertEqual(local_ai.transcribe_audio(self.audio), ["complete CPU result"])
            self.assertEqual(local_ai.transcribe_audio(self.audio), ["complete CPU result"])
        self.assertEqual([call.args[0] for call in load.call_args_list], ["cuda", "cpu", "cpu"])

    def test_cuda_construction_failure_retries_cpu(self):
        cpu = Mock()
        cpu.transcribe.return_value = (iter(["cpu"]), None)
        with patch.dict(os.environ, {"CLIP_DEVICE": "cuda"}), patch.object(
            local_ai, "_load_model", side_effect=[RuntimeError("GPU init"), cpu]
        ):
            self.assertEqual(local_ai.transcribe_audio(self.audio), ["cpu"])

    def test_cpu_failure_is_visible_instead_of_silent_empty_transcription(self):
        with patch.object(local_ai, "_load_model", side_effect=RuntimeError("model missing")):
            with self.assertRaisesRegex(RuntimeError, "model missing"):
                local_ai.transcribe_audio(self.audio)

    def test_auto_without_cuda_uses_cpu(self):
        with patch.dict(os.environ, {"CLIP_DEVICE": "auto"}), patch.dict(
            sys.modules, {"ctranslate2": SimpleNamespace(get_cuda_device_count=lambda: 0)}
        ):
            self.assertEqual(local_ai._requested_device(), "cpu")


class OllamaTests(unittest.TestCase):
    def test_only_loopback_without_credentials_or_path_is_accepted(self):
        self.assertEqual(local_ai._local_ollama_url("http://localhost:11434"),
                         "http://127.0.0.1:11434/api/chat")
        self.assertEqual(local_ai._local_ollama_url("http://[::1]:11434"),
                         "http://[::1]:11434/api/chat")
        for value in ("https://api.example.org", "http://192.168.1.1:11434",
                      "http://127.0.0.1.example.org", "http://user:password@127.0.0.1",
                      "http://127.0.0.1/api", "http://localhost?redirect=remote"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                local_ai._local_ollama_url(value)

    @patch.dict(os.environ, {"CLIP_DEVICE": "cpu"})
    def test_chat_adapter_sends_json_options_and_returns_expected_shape(self):
        completion = local_ai._OllamaCompletions("http://127.0.0.1:11434", 10)
        completion.opener = Mock()
        completion.opener.open.return_value = io.BytesIO(json.dumps({
            "message": {"content": '{"title":"Local"}'}, "done": True,
        }).encode())
        response = completion.create(
            model="gemma3:1b", messages=[{"role": "user", "content": "hello"}],
            max_tokens=80, temperature=0.2, response_format={"type": "json_object"},
        )
        payload = json.loads(completion.opener.open.call_args.args[0].data)
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["format"], "json")
        self.assertEqual(payload["options"], {"temperature": 0.2, "num_predict": 80, "num_gpu": 0})
        self.assertEqual(response.choices[0].message.content, '{"title":"Local"}')

    def test_redirects_are_rejected(self):
        from urllib.error import HTTPError
        from urllib.request import Request
        with self.assertRaises(HTTPError):
            local_ai._NoRedirect().redirect_request(
                Request("http://127.0.0.1:11434/api/chat"), None, 302, "Redirect", {},
                "https://remote.example/api/chat",
            )


class VideoTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.output = Path(self.directory.name) / "clip.mp4"
        self.command = ["ffmpeg", "-y", "-ss", "5", "-i", "input.mp4", "-vf", "scale=640:360",
                        "-c:v", "h264_nvenc", "-preset", "p4", "-rc", "vbr", "-cq", "21",
                        "-gpu", "0", "-b:v", "0", "-pix_fmt", "yuv420p", "-c:a", "aac",
                        "-b:a", "128k", "-movflags", "+faststart", str(self.output)]
        media_runtime._detect_cached.cache_clear()

    def tearDown(self):
        self.directory.cleanup()

    def test_force_cpu_never_probes_gpu(self):
        with patch.dict(os.environ, {"CLIP_VIDEO_ENCODER": "cpu"}), patch.object(
            media_runtime.subprocess, "run"
        ) as run:
            self.assertEqual(media_runtime.detect_video_encoder("ffmpeg"), "libx264")
            run.assert_not_called()

    def test_missing_gpu_uses_cpu_and_probes_supported_frame_size(self):
        with patch.dict(os.environ, {"CLIP_VIDEO_ENCODER": "auto"}), patch.object(
            media_runtime.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout="h264_nvenc"),
                subprocess.CompletedProcess([], 1, stderr=b"driver missing"),
            ]
        ) as run:
            self.assertEqual(media_runtime.detect_video_encoder("ffmpeg"), "libx264")
        self.assertIn("color=black:s=320x240:r=25:d=0.2", run.call_args.args[0])

    def test_gpu_failure_retries_cpu_preserving_filters_audio_and_seek(self):
        commands = []
        def fake_run(command, **kwargs):
            commands.append(command)
            if len(commands) == 1:
                self.output.write_bytes(b"partial")
                return subprocess.CompletedProcess(command, 1, stderr=b"GPU unavailable")
            self.output.write_bytes(b"encoded CPU video")
            return subprocess.CompletedProcess(command, 0, stderr=b"")
        with patch.object(media_runtime.subprocess, "run", side_effect=fake_run):
            self.assertEqual(media_runtime.run_ffmpeg(self.command).returncode, 0)
        retry = commands[1]
        self.assertEqual(retry[retry.index("-c:v") + 1], "libx264")
        self.assertEqual(retry[retry.index("-crf") + 1], "21")
        self.assertEqual(retry[retry.index("-ss") + 1], "5")
        self.assertEqual(retry[retry.index("-vf") + 1], "scale=640:360")
        self.assertEqual(retry[retry.index("-c:a") + 1], "aac")
        self.assertEqual(retry[retry.index("-b:a") + 1], "128k")
        self.assertNotIn("-gpu", retry)
        self.assertNotIn("-cq", retry)
        self.assertNotIn("-b:v", retry)

    def test_empty_output_is_failure_even_after_success_exit_code(self):
        self.output.touch()
        command = ["ffmpeg", "-y", "-i", "input.mp4", "-c:v", "libx264", str(self.output)]
        with patch.object(media_runtime.subprocess, "run", return_value=subprocess.CompletedProcess(
            command, 0, stderr=b""
        )), self.assertRaisesRegex(RuntimeError, "archivo de video"):
            media_runtime.run_ffmpeg(command)

    def test_failed_cpu_retry_is_not_accepted_despite_partial_file(self):
        self.output.write_bytes(b"partial corrupt output")
        with patch.object(media_runtime.subprocess, "run", return_value=subprocess.CompletedProcess(
            self.command, 1, stderr=b"filter failed"
        )) as run, self.assertRaisesRegex(RuntimeError, "filter failed"):
            media_runtime.run_ffmpeg(self.command)
        self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
