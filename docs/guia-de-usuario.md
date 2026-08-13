# Guía de usuario

Esta guía está pensada para estudiantes, personal de soporte técnico, desarrolladores y
cualquier persona que recién empieza en ciberseguridad defensiva. No asume conocimiento previo
de la herramienta — solo que puedes abrir una terminal y ejecutar comandos básicos.

> Analiza únicamente archivos de log que te pertenezcan o que estés autorizado a revisar.

## 1. ¿Qué es Hebron Log Analyzer?

Es una herramienta de línea de comandos (CLI) que lee archivos de log — los archivos de texto
donde las aplicaciones y sistemas registran lo que hacen — y te ayuda a entenderlos rápido: los
interpreta, agrupa lo repetido, calcula estadísticas, y señala patrones que quizás merezcan tu
atención. Todo esto ocurre **en tu propio equipo**, sin enviar nada a internet.

## 2. Instalación (una sola vez)

```bash
python -m venv .venv
```

```bash
# Windows
.venv\Scripts\activate
```

```bash
# Linux/macOS
source .venv/bin/activate
```

```bash
pip install -e ".[dev]"
```

Verifica que quedó instalada:

```bash
hla version
```

## 3. Tu primer análisis

El proyecto incluye logs sintéticos (inventados, sin datos reales) en `examples/logs/` para que
puedas practicar sin arriesgar información sensible. Empecemos con el más simple:

```bash
hla analyze examples/logs/application.log
```

Vas a ver, en este orden:

1. Un **resumen ejecutivo**: cuántos archivos y líneas se procesaron, y cuánto tardó.
2. La **calidad del procesamiento**: cuántas líneas se lograron interpretar.
3. La **distribución por severidad**: cuántos eventos INFO, ADVERTENCIA, ERROR, etc.
4. Los **eventos más frecuentes**: mensajes repetidos agrupados en una sola fila.
5. Las **direcciones IP principales**: quién genera más actividad.
6. Los **hallazgos heurísticos**: patrones que ameritan una revisión (si los hay).

Prueba también con un log de autenticación, que contiene varios intentos fallidos de inicio de
sesión a propósito:

```bash
hla analyze examples/logs/authentication.log
```

Fíjate en la sección de hallazgos heurísticos: debería aparecer "Fallos de autenticación
repetidos" con la IP responsable y una recomendación de qué revisar.

## 4. Generar un reporte HTML

La consola es útil para una revisión rápida, pero para leer con calma (o compartir con alguien
más) conviene el reporte HTML:

```bash
hla analyze examples/logs/nginx_access.log --report html --output-dir mis-reportes
```

Abre `mis-reportes/analysis.html` en tu navegador — funciona sin conexión a internet, no carga
nada externo, y puedes adjuntarlo a un correo o ticket sin preocuparte por dependencias.

Este log de ejemplo (`nginx_access.log`) simula tráfico web con una IP escaneando rutas
sensibles y un pico de errores de servidor, así que deberías ver varios hallazgos heurísticos
distintos en la sección correspondiente.

## 5. Analizar varios archivos a la vez

Puedes apuntar a un directorio completo:

```bash
hla analyze examples/logs --recursive --report html --report json --report csv --output-dir mis-reportes
```

Esto genera los cuatro tipos de reporte de una sola vez a partir de los siete logs de ejemplo
del proyecto (aplicación, autenticación, nginx, syslog, JSON estructurado, mixto, y uno
comprimido en `.gz`).

## 6. Anonimizar direcciones IP antes de compartir

Si vas a compartir un reporte fuera de tu equipo, considera anonimizar las IPs:

```bash
hla analyze examples/logs --recursive --anonymize --report html --output-dir mis-reportes
```

Cada dirección real se reemplaza por un alias (`IP-001`, `IP-002`, ...) de forma consistente en
todo el reporte. Esto reduce la exposición directa de las IPs, pero **no es anonimización
irreversible**: sigue siendo tu responsabilidad revisar el reporte por si contiene otros datos
sensibles (nombres de usuario, rutas internas, etc.) antes de compartirlo.

## 7. Cambiar el idioma

Español es el idioma predeterminado. Si necesitas la salida en inglés (por ejemplo, para
compartirla con un equipo internacional):

```bash
hla analyze examples/logs/application.log --language en
```

## 8. Cómo interpretar un hallazgo heurístico

Cada hallazgo tiene esta estructura:

- **Título y regla**: qué patrón se detectó (por ejemplo, "Sondeo de rutas sensibles").
- **Severidad**: qué tan grave se estima el patrón.
- **Confianza**: qué tan fuerte es la señal — no es una probabilidad exacta, es una estimación
  cualitativa.
- **Evidencia**: cuántas líneas de log respaldan este hallazgo.
- **IPs relacionadas**: qué direcciones están involucradas.
- **Recomendación**: qué deberías revisar a continuación.
- **Nota de falsos positivos**: explicaciones benignas comunes para este mismo patrón.

Un hallazgo heurístico **no es** una alarma de "ataque confirmado". Es una pista mecánica que
un humano debe validar en el contexto real del sistema. Por eso todo reporte incluye, siempre:

> Los hallazgos heurísticos no son prueba de actividad maliciosa y deben validarse en contexto.

## 9. Las seis reglas heurísticas actuales

| Regla (`rule_id`) | Qué detecta |
|---|---|
| `repeated-auth-failures` | Muchos fallos de autenticación desde la misma IP en poco tiempo. |
| `http-5xx-spike` | Un pico de respuestas de error de servidor (5xx). |
| `repeated-404-single-ip` | Una misma IP generando muchas respuestas "no encontrado" (404). |
| `sensitive-path-probing` | Solicitudes repetidas a rutas como `/.env`, `/wp-admin`, `/.git`. |
| `critical-error-repetition` | Un mismo error crítico repitiéndose con frecuencia. |
| `access-denied-repetition` | Muchos eventos de acceso denegado o no autorizado. |

Los umbrales que activan cada regla están centralizados y documentados en
`docs/security-and-privacy.md`.

## 10. Qué NO hace esta herramienta

- No confirma ataques ni incidentes de seguridad — solo señala patrones para que tú decidas.
- No escanea redes, puertos, ni realiza pruebas de intrusión.
- No hace búsquedas GeoIP ni ubica físicamente una dirección IP.
- No se conecta a internet ni a ningún servicio externo.
- No modifica ni elimina tus archivos de log originales.
- No sustituye el criterio de un analista humano ni una investigación formal de seguridad.

## 11. Próximos pasos

- Consulta [docs/supported-formats.md](supported-formats.md) para ver qué formatos de log se
  reconocen automáticamente.
- Consulta [docs/security-and-privacy.md](security-and-privacy.md) para entender en detalle la
  anonimización y las limitaciones de las heurísticas.
- Consulta [docs/report-schema.md](report-schema.md) si vas a consumir el JSON desde un script.
- Si quieres contribuir, revisa [CONTRIBUTING.md](../CONTRIBUTING.md).
