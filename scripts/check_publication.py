"""Check public source files without printing potential secret values."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
IGNORED_DIRS = {'.git', '.venv', 'venv', '__pycache__', '.cache', '.validation',
                'models', 'node_modules', 'cache_videos', 'cachevideos', 'outputs', 'data'}
TEXT_SUFFIXES = {'.py', '.md', '.txt', '.toml', '.json', '.yml', '.yaml', '.ps1',
                 '.bat', '.html', '.css', '.js', '.example'}
PATTERNS = {
    'JWT': re.compile(r'eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}'),
    'private key': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    'service token': re.compile(r'\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})'),
    'storage key': re.compile(r'AccountKey=[A-Za-z0-9+/]{30,}={0,2}'),
    'personal Windows path': re.compile(r'[A-Za-z]:[\\/]+Users[\\/]+(?!Public\b|Default\b)[A-Za-z0-9_.-]+[\\/]'),
}
CLOUD_IMPORTS = {'openai', 'azure', 'supabase', 'clerk', 'google_auth_oauthlib'}


def public_files():
    """Honor .gitignore inside a repository; otherwise inspect the distribution."""
    if (ROOT / '.git').exists():
        result = subprocess.run(['git', '-c', 'safe.directory=' + str(ROOT), '-C', str(ROOT), 'ls-files', '--cached',
                                 '--others', '--exclude-standard', '-z'],
                                capture_output=True, check=True)
        return [ROOT / name.decode('utf-8') for name in result.stdout.split(b'\0') if name]
    return [p for p in ROOT.rglob('*') if p.is_file()
            and not any(part in IGNORED_DIRS for part in p.relative_to(ROOT).parts)
            and p.name not in {'.original-hashes.json', '.env'}
            and not p.name.endswith('.pyc')]


def check():
    findings = []
    paths = public_files()
    for path in paths:
        relative = path.relative_to(ROOT).as_posix()
        name = path.name.lower()
        if (name == '.env' or name.startswith('.env.')) and name != '.env.example':
            findings.append(f'{relative}: configuración privada versionada')
        if name == '.original-hashes.json':
            findings.append(f'{relative}: inventario privado de preparación')
        if name == 'secrets.toml' or name.startswith('cookies') or name.endswith(('.pem', '.key', '.exe', '.dll', '.gguf', '.safetensors')):
            findings.append(f'{relative}: archivo privado o dependencia binaria')
        if path.stat().st_size >= 50 * 1024 * 1024:
            findings.append(f'{relative}: archivo de 50 MiB o más')
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {'.gitignore', '.gitattributes'}:
            continue
        content = path.read_text(encoding='utf-8-sig')
        for label, pattern in PATTERNS.items():
            if pattern.search(content):
                findings.append(f'{relative}: {label} (valor oculto)')
        if path.suffix == '.py':
            try:
                tree = ast.parse(content, filename=relative)
            except SyntaxError as exc:
                findings.append(f'{relative}:{exc.lineno}: sintaxis inválida')
                continue
            for node in ast.walk(tree):
                modules = [n.name for n in node.names] if isinstance(node, ast.Import) else ([node.module or ''] if isinstance(node, ast.ImportFrom) else [])
                if any(module.split('.')[0] in CLOUD_IMPORTS for module in modules):
                    findings.append(f'{relative}:{node.lineno}: dependencia de servicio externo')
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'st' and node.attr == 'secrets':
                    findings.append(f'{relative}:{node.lineno}: configuración privada de Streamlit')
    if findings:
        print('Revisión fallida:\n' + '\n'.join(findings))
        return 1
    print(f'OK: {len(paths)} archivos revisados; sin coincidencias de claves conocidas ni dependencias cloud.')
    return 0


if __name__ == '__main__':
    sys.exit(check())
