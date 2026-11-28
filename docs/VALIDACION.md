# Validación de la preparación

Comprobaciones locales realizadas:

- Los 127 archivos originales registrados conservaron sus hashes SHA-256.
- Sintaxis de los archivos Python y scripts PowerShell correcta.
- 13 pruebas de adaptadores: CPU, respaldo ante fallos CUDA, llamadas Ollama locales y validación de resultados FFmpeg.
- Render real de un video sintético de 320 × 240 mediante FFmpeg/libx264 en CPU: archivo de salida generado correctamente.
- Revisión de publicación sin coincidencias de claves reconocibles ni importaciones de servicios cloud.
- Comparación adicional contra valores privados de las configuraciones originales: cero coincidencias en la copia pública.

No se ejecutó el instalador completo, no se descargaron modelos y no se realizó una transcripción real ni una prueba integral de la interfaz. Tampoco se certificaron todas las GPU, sistemas operativos o plataformas de descarga. El instalador comprueba dependencias y comunica errores al ejecutarse.

Esta carpeta no se ha publicado en GitHub. La guía de publicación explica cómo crear el repositorio y subir su contenido.
