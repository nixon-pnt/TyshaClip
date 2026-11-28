# Contribuir

Usa Python 3.11 y un entorno virtual. Mantén disponible el modo CPU al cambiar transcripción o render. La aplicación debe seguir funcionando sin cuentas ni claves de servicios externos.

Antes de proponer un cambio, ejecuta:

```powershell
python -m unittest discover -s tests -v
python scripts/check_publication.py
```

Para cambios de video, comprueba un clip corto de prueba con y sin subtítulos. No adjuntes videos privados, credenciales, cookies, modelos o ejecutables. Indica sistema operativo, modo CPU/GPU, cambio observado y pasos de reproducción.
