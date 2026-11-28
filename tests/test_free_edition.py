import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class FreeEditionTests(unittest.TestCase):
    def test_no_commercial_gate_calls(self):
        tree = ast.parse((ROOT / 'Clip.py').read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertFalse(node.func.id.startswith(('gate_', 'is_premium', 'show_premium', 'has_premium')))
                self.assertNotEqual(node.func.id, 'is_gold')

    def test_landing_english_keys_exist(self):
        tree = ast.parse((ROOT / 'Clip.py').read_text(encoding='utf-8'))
        node = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'TEXTOS' for t in n.targets))
        texts = ast.literal_eval(node.value)
        for key in texts['es']:
            if key.startswith('land_'):
                self.assertIn(key, texts['en'])
                self.assertTrue(texts['en'][key])
