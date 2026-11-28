# Revisión de publicación y privacidad

Se revisó la edición local, sin modificar el código original.

- Cero coincidencias con los valores privados de los archivos originales de configuración.
- Sin claves de Azure, OpenAI, Supabase, Clerk, OAuth o correo en los archivos públicos revisados.
- Se eliminó el inventario temporal de preparación que contenía rutas de la máquina original.
- Se retiraron las cargas de fuentes Google e iconos externos de la interfaz.
- El historial solo permite descargar videos MP4 resueltos dentro de `outputs/`; rechaza rutas externas y otros tipos de archivo.
- Ollama y el diagnóstico aceptan únicamente conexiones HTTP de loopback, sin proxies ni redirecciones.
- Streamlit escucha en `127.0.0.1`, con protección XSRF y CORS habilitada. No es una edición para exponer como servidor público.
- El comprobador de publicación detecta configuraciones `.env` que se hayan añadido a Git por error.

## Conexiones que permanecen

Ollama utiliza una API **local sin claves**. Las funciones de videos por URL utilizan yt-dlp, metadatos públicos, miniaturas y reproductores de YouTube/Twitch. El instalador descarga herramientas y modelos. Por tanto, esta edición no significa «cero APIs» ni «cero Internet»; significa que no incluye credenciales personales ni necesita servicios de IA de pago.

## Límites de la revisión

Pasaron las pruebas automatizadas y un render sintético real por CPU. No se ejecutaron la instalación completa, una transcripción con modelos reales ni una auditoría de vulnerabilidades de todas las dependencias instaladas. La revisión no garantiza ausencia absoluta de vulnerabilidades. No publiques `.env`, cookies, modelos, videos ni la carpeta original superior.

La conexión GitHub reconoce la cuenta del propietario, pero no devolvió repositorios accesibles durante esta revisión. No se publicó ningún archivo.
