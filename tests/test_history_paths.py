"""Exercise the application's path boundary without starting Streamlit."""
import ast
from pathlib import Path
import tempfile
import unittest


class HistoryPathsTests(unittest.TestCase):
    def test_only_videos_inside_outputs_are_downloadable(self):
        source = Path(__file__).resolve().parents[1] / 'Clip.py'
        tree = ast.parse(source.read_text(encoding='utf-8-sig'))
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                        and n.name == '_es_resultado_local')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / 'outputs'
            output.mkdir()
            valid = output / 'clip.mp4'
            valid.write_bytes(b'video')
            private = root / 'private.mp4'
            private.write_bytes(b'private')
            text = output / 'private.txt'
            text.write_text('private')
            scope = {'carpeta_salida': str(output)}
            exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), 'exec'), scope)
            allowed = scope['_es_resultado_local']
            self.assertTrue(allowed(str(valid)))
            for path in [str(private), str(text), str(output / '..' / 'private.mp4'), None, str(output / 'absent.mp4')]:
                self.assertFalse(allowed(path))
