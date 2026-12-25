# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto adopta [Versionado Semántico](https://semver.org/lang/es/).

## [1.0.0] - 2026-10-05

### Añadido
- Frontend en Bash `VolDump.sh` que automatiza análisis forense de memoria con Volatility 3 y 2.
- Detección automática del SO del volcado (Windows, Linux, macOS) y del perfil de Volatility 2.
- Instalación automática de Volatility 3 en entorno virtual propio (PEP 668).
- Hashes MD5 y SHA-256 del volcado para la cadena de custodia y salida organizada por categorías.
- Modo interactivo y desatendido; análisis de la memoria del propio equipo (AVML/`/proc/kcore`).
- Documentación completa y licencia MIT.

[1.0.0]: https://github.com/Mayky23/VolDump/releases/tag/v1.0.0
