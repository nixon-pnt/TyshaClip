# Alcance de esta edición local

Esta carpeta es una copia preparada para distribución. La aplicación original que estaba en la carpeta superior se mantiene separada.

## Adaptaciones

- Se conserva la interfaz principal de `Clip.py` y su procesamiento de clips, layouts, audio y subtítulos.
- Azure Whisper se sustituye por faster-whisper local. Azure GPT se sustituye por Ollama en el propio equipo.
- Se eliminan servicios de autenticación, límites comerciales por créditos, pagos, OAuth de YouTube, correo y almacenamiento remoto.
- Los resultados se conservan localmente y se ofrecen para descargar desde la aplicación.
- Se agrega configuración de CPU/GPU y recuperación por CPU cuando falla la aceleración.
- Se agregan instalación y arranque para Windows, requisitos, licencia MIT y comprobaciones de publicación.

## Archivos no incluidos

- `.streamlit/secrets.toml`, cookies, claves, credenciales y registros privados.
- Videos descargados, clips, miniaturas de caché, modelos y entornos Python.
- `ffmpeg.exe` y `ffprobe.exe`: el instalador descarga FFmpeg.
- `arial.ttf` y otras fuentes sin una licencia de redistribución identificada.
- `Prueba/`: copia histórica que se consultó como referencia, no es el punto de entrada público.
- `backend/`, la página de cuentas y los módulos originales de correo/cobros: pertenecen a la versión de servicios en la nube. Esta edición usa Streamlit y no necesita ese servidor adicional.
- La copia de `bgutil-ytdlp-pot-provider`: no se redistribuye ese repositorio ni se inicia un servicio auxiliar. Las restricciones de plataformas pueden requerir procedimientos adicionales fuera del instalador básico.
- Lanzadores que apuntaban a carpetas privadas externas al proyecto.

## Validación

Las pruebas de los adaptadores cubren selección CPU, recuperación ante fallos de CUDA, comunicación local y fallos del render. La comprobación de publicación busca archivos sensibles, claves reconocibles y dependencias cloud residuales.

Los scripts de instalación se revisan sin ejecutarlos sobre la máquina del autor. Las pruebas sin modelos no certifican tiempos de procesamiento, calidad de transcripción, todas las GPU ni descargas de cada plataforma. Consulta `VALIDACION.md` para los resultados concretos de la preparación.
