# Changelog

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [10.2] - 2026-12-25

### Corregido
- Una ruta que no existe o una categoría mal escrita se detectan al momento. Antes el error salía después de instalar Volatility y calcular los hashes del volcado.

### Añadido
- Pruebas en `tests/`. Comprobado que los 76 plugins de Volatility 3 del catálogo existen en la versión 2.28.2.

## [10.1] - 2026-10-05

Este archivo empieza en la versión 10.1. Qué incluye:

- Frontend en Bash `VolDump.sh` que automatiza análisis forense de memoria con Volatility 3 y 2.
- Detección automática del SO del volcado (Windows, Linux, macOS) y del perfil de Volatility 2.
- Instalación automática de Volatility 3 en entorno virtual propio (PEP 668).
- Hashes MD5 y SHA-256 del volcado para la cadena de custodia y salida organizada por categorías.
- Modo interactivo y desatendido; análisis de la memoria del propio equipo (AVML/`/proc/kcore`).

## Versiones anteriores

Sus cambios están en el [historial de commits](https://github.com/Mayky23/VolDump/commits/main).

| Versión | Fecha |
| --- | --- |
| 10.0 | 2025-02-26 |
| 9.9 | 2025-02-25 |
| 9.8 | 2025-02-25 |
| 9.7 | 2025-02-25 |
| 9.6 | 2025-02-25 |
| 9.5 | 2025-02-25 |
| 9.4 | 2025-02-25 |
| 9.3 | 2025-02-23 |
| 9.2 | 2025-02-22 |
| 9.1 | 2025-02-22 |
| 9.0 | 2025-02-22 |
| 8.8 | 2025-02-10 |
| 8.7 | 2025-02-10 |
| 8.6 | 2025-02-10 |
| 8.5 | 2025-02-10 |
| 8.4 | 2025-02-10 |
| 8.3 | 2025-02-10 |
| 8.2 | 2025-02-10 |
| 8.1 | 2025-02-10 |
| 8.0 | 2025-02-10 |
| 7.2 | 2025-02-09 |
| 7.1 | 2025-02-09 |
| 7.0 | 2025-02-09 |
| 6.0 | 2025-02-09 |
| 5.0 | 2025-02-09 |
| 4.0 | 2025-02-09 |
| 3.2 | 2025-02-09 |
| 3.1 | 2025-02-09 |
| 3.0 | 2025-02-09 |
| 2.0 | 2025-02-09 |
| 1.0 | 2025-01-10 |

[10.2]: https://github.com/Mayky23/VolDump/releases/tag/v10.2.0
[10.1]: https://github.com/Mayky23/VolDump/releases/tag/v10.1.0
