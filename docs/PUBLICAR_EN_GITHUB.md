# Publicar esta copia en GitHub

La raíz del repositorio debe ser **esta carpeta `GitHub`**, donde están `Clip.py`, `README.md` y `LICENSE`. No publiques la carpeta superior: contiene la aplicación original y configuraciones privadas.

## Con GitHub Desktop

1. Instala [GitHub Desktop](https://desktop.github.com/) e inicia sesión en tu cuenta.
2. Si esta carpeta aún no es un repositorio, abre una terminal aquí y ejecuta `git init -b main`.
3. En GitHub Desktop, selecciona **File → Add local repository** y elige esta carpeta.
4. Revisa la lista de archivos. Debe incluir el código, imágenes de interfaz, documentos y scripts; no debe incluir `.env`, `secrets.toml`, cookies, videos, modelos ni ejecutables.
5. Crea el primer commit y usa **Publish repository**. Elige nombre, descripción y visibilidad.

## Con Git

Crea un repositorio vacío en tu cuenta de GitHub, sin README ni licencia adicionales. Desde **esta carpeta**, ejecuta:

```powershell
git init -b main
python scripts/check_publication.py
git add .
git diff --cached --stat
git status
git commit -m "Publicar edición local de TyshaClip"
git remote add origin https://github.com/TU_USUARIO/TU_REPOSITORIO.git
git push -u origin main
```

Sustituye `TU_USUARIO` y `TU_REPOSITORIO`. Si `python` no está disponible globalmente, usa `.\.venv\Scripts\python.exe`. La revisión automática es una ayuda; revisa también los archivos del commit.

No hay un remoto, cuenta o publicación configurados automáticamente. La preparación de esta carpeta no sube contenido a Internet.

## Archivos que se descargan al instalar

No añadas FFmpeg, entornos Python, modelos ni videos a Git para que el programa funcione: `INSTALAR.bat` prepara las dependencias. GitHub [bloquea archivos de más de 100 MiB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github). Los datos y credenciales están excluidos por `.gitignore`.

## Antes de compartir una actualización

```powershell
python -m unittest discover -s tests -v
python scripts/check_publication.py
git diff
```

El archivo `.env.example` contiene configuración pública y puede versionarse. No fuerces la inclusión de archivos ignorados con `git add -f`. Para reportar fallos, elimina rutas personales, URLs privadas y contenido de videos de los registros que compartas.
