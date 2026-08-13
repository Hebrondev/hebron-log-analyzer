"""Centralized, typed localization for user-facing text.

This module is the single place where narrative/UI strings live. No other
module should branch on ``if language == ...``; instead, callers pass the
current :class:`~hebron_log_analyzer.models.Language` to :func:`translate`,
:func:`severity_label`, :func:`confidence_label`, :func:`timeline_interval_label`,
or :func:`heuristic_text` and get back the resolved string.

Technical/schema values (severity enum values in JSON, IP classification,
rule ids, HTTP methods/status codes, report file names, parser/format ids)
are intentionally left untranslated everywhere — only human-facing prose is
localized. See ``docs/security-and-privacy.md`` and the README for the
full list of what stays in English by design.
"""

from __future__ import annotations

from hebron_log_analyzer.exceptions import (
    AnalysisCancelledError,
    FileAccessError,
    HebronLogAnalyzerError,
    InvalidConfigurationError,
    ReportGenerationError,
    UnsupportedFormatError,
)
from hebron_log_analyzer.models import Language, Severity

DEFAULT_LANGUAGE = Language.ES

# ---------------------------------------------------------------------------
# Severity / confidence / timeline-interval display labels
# ---------------------------------------------------------------------------

SEVERITY_LABELS: dict[Severity, dict[Language, str]] = {
    Severity.TRACE: {Language.ES: "TRAZA", Language.EN: "TRACE"},
    Severity.DEBUG: {Language.ES: "DEPURACIÓN", Language.EN: "DEBUG"},
    Severity.INFO: {Language.ES: "INFO", Language.EN: "INFO"},
    Severity.NOTICE: {Language.ES: "AVISO", Language.EN: "NOTICE"},
    Severity.WARNING: {Language.ES: "ADVERTENCIA", Language.EN: "WARNING"},
    Severity.ERROR: {Language.ES: "ERROR", Language.EN: "ERROR"},
    Severity.CRITICAL: {Language.ES: "CRÍTICO", Language.EN: "CRITICAL"},
    Severity.ALERT: {Language.ES: "ALERTA", Language.EN: "ALERT"},
    Severity.EMERGENCY: {Language.ES: "EMERGENCIA", Language.EN: "EMERGENCY"},
    Severity.UNKNOWN: {Language.ES: "DESCONOCIDO", Language.EN: "UNKNOWN"},
}

CONFIDENCE_LABELS: dict[str, dict[Language, str]] = {
    "low": {Language.ES: "baja", Language.EN: "low"},
    "medium": {Language.ES: "media", Language.EN: "medium"},
    "high": {Language.ES: "alta", Language.EN: "high"},
}

TIMELINE_INTERVAL_LABELS: dict[str, dict[Language, str]] = {
    "minute": {Language.ES: "minuto", Language.EN: "minute"},
    "hour": {Language.ES: "hora", Language.EN: "hour"},
    "day": {Language.ES: "día", Language.EN: "day"},
}


def severity_label(severity: Severity, language: Language) -> str:
    """Return the display label for ``severity`` in ``language``."""
    return SEVERITY_LABELS[severity][language]


def confidence_label(confidence: str, language: Language) -> str:
    """Return the display label for a confidence value, falling back to the raw value."""
    return CONFIDENCE_LABELS.get(confidence, {}).get(language, confidence)


def timeline_interval_label(interval: str, language: Language) -> str:
    """Return the display label for a timeline bucket interval name."""
    return TIMELINE_INTERVAL_LABELS.get(interval, {}).get(language, interval)


# ---------------------------------------------------------------------------
# General UI strings (CLI help/messages, console labels, HTML section text)
# ---------------------------------------------------------------------------

_UI: dict[str, dict[Language, str]] = {
    # --- CLI: app / command help -------------------------------------------------
    "cli.app.help": {
        Language.ES: "Análisis local de logs para desarrolladores, soporte TI y ciberseguridad defensiva.",
        Language.EN: "Local-first log analysis for developers, IT support and defensive security.",
    },
    "cli.analyze.help": {
        Language.ES: "Analiza uno o más archivos de log y genera los reportes solicitados.",
        Language.EN: "Analyze one or more log files and produce the requested reports.",
    },
    "cli.analyze.arg.path": {
        Language.ES: "Un archivo de log o un directorio que contenga archivos de log.",
        Language.EN: "A log file or a directory containing log files.",
    },
    "cli.analyze.opt.report": {
        Language.ES: "Reporte(s) a generar: console, html, json, csv.",
        Language.EN: "Report(s) to generate: console, html, json, csv.",
    },
    "cli.analyze.opt.output_dir": {
        Language.ES: "Directorio donde se escriben los reportes html/json/csv.",
        Language.EN: "Directory where html/json/csv reports are written.",
    },
    "cli.analyze.opt.recursive": {
        Language.ES: "Recorre subdirectorios cuando la ruta es un directorio.",
        Language.EN: "Recurse into subdirectories when path is a directory.",
    },
    "cli.analyze.opt.anonymize": {
        Language.ES: "Reemplaza direcciones IP por alias estables en toda la salida.",
        Language.EN: "Replace IP addresses with stable aliases in all output.",
    },
    "cli.analyze.opt.format": {
        Language.ES: "Fuerza un formato en vez de detectarlo automáticamente: auto, json, syslog, web, generic.",
        Language.EN: "Force a format instead of auto-detecting: auto, json, syslog, web, generic.",
    },
    "cli.analyze.opt.max_lines": {
        Language.ES: "Deja de leer cada archivo después de esta cantidad de líneas.",
        Language.EN: "Stop reading each file after this many lines.",
    },
    "cli.analyze.opt.encoding": {
        Language.ES: "Codificación de texto usada para leer los archivos de log.",
        Language.EN: "Text encoding used to read log files.",
    },
    "cli.analyze.opt.include": {
        Language.ES: "Procesa únicamente archivos que coincidan con este patrón glob.",
        Language.EN: "Only process files matching this glob pattern.",
    },
    "cli.analyze.opt.exclude": {
        Language.ES: "Omite archivos que coincidan con este patrón glob.",
        Language.EN: "Skip files matching this glob pattern.",
    },
    "cli.analyze.opt.top": {
        Language.ES: "Cantidad de eventos/IPs principales a conservar en el reporte.",
        Language.EN: "Number of top events/IPs to keep in the report.",
    },
    "cli.analyze.opt.sample_size": {
        Language.ES: "Cantidad máxima de mensajes de muestra guardados por firma de evento.",
        Language.EN: "Maximum number of sample messages stored per event signature.",
    },
    "cli.analyze.opt.debug": {
        Language.ES: "Muestra el traceback completo y detalles internos en caso de error.",
        Language.EN: "Show full tracebacks and internal details on error.",
    },
    "cli.analyze.opt.language": {
        Language.ES: "Idioma de la salida: es (predeterminado) o en.",
        Language.EN: "Output language: es (default) or en.",
    },
    "cli.formats.help": {
        Language.ES: "Lista los formatos de log soportados por esta versión de Hebron Log Analyzer.",
        Language.EN: "List the log formats supported by this version of Hebron Log Analyzer.",
    },
    "cli.version.help": {
        Language.ES: "Muestra la versión instalada de Hebron Log Analyzer.",
        Language.EN: "Show the installed Hebron Log Analyzer version.",
    },
    # --- CLI: runtime messages -----------------------------------------------------
    "cli.error.prefix": {Language.ES: "Error:", Language.EN: "Error:"},
    "cli.error.unexpected_prefix": {
        Language.ES: "Error inesperado:",
        Language.EN: "Unexpected error:",
    },
    "cli.error.debug_hint": {
        Language.ES: "Ejecuta con --debug para ver el traceback completo.",
        Language.EN: "Run with --debug for the full traceback.",
    },
    "cli.error.unexpected": {
        Language.ES: "Ocurrió un error inesperado.",
        Language.EN: "An unexpected error occurred.",
    },
    "cli.error.input_path_missing": {
        Language.ES: "La ruta de entrada no existe: {path}",
        Language.EN: "The input path does not exist: {path}",
    },
    "cli.error.insufficient_permissions": {
        Language.ES: "No hay permisos suficientes para leer el archivo o directorio.",
        Language.EN: "The file or directory could not be read due to insufficient permissions.",
    },
    "cli.error.no_compatible_logs": {
        Language.ES: "No se encontraron logs compatibles en la ruta seleccionada.",
        Language.EN: "No compatible log files were found in the selected path.",
    },
    "cli.error.unsupported_format": {
        Language.ES: "El formato de log no es compatible: {format}",
        Language.EN: "The log format is not supported: {format}",
    },
    "cli.error.invalid_configuration": {
        Language.ES: "La configuración no es válida.",
        Language.EN: "The configuration is invalid.",
    },
    "cli.error.read_failure": {
        Language.ES: "No se pudo leer el archivo.",
        Language.EN: "The file could not be read.",
    },
    "cli.error.read_failure_path": {
        Language.ES: "No se pudo leer el archivo: {path}",
        Language.EN: "The file could not be read: {path}",
    },
    "cli.error.invalid_output_directory": {
        Language.ES: "No se puede usar el directorio de salida seleccionado: {output_dir}",
        Language.EN: "The selected output directory cannot be used: {output_dir}",
    },
    "cli.error.report_generation": {
        Language.ES: "No se pudo generar el reporte.",
        Language.EN: "The report could not be generated.",
    },
    "cli.error.report_generation_directory": {
        Language.ES: "No se pudo generar el reporte en el directorio de salida: {output_dir}",
        Language.EN: "The report could not be generated in the output directory: {output_dir}",
    },
    "cli.error.analysis_cancelled": {
        Language.ES: "El análisis fue cancelado.",
        Language.EN: "The analysis was cancelled.",
    },
    "cli.error.operation_failed": {
        Language.ES: "No se pudo completar la operación.",
        Language.EN: "The operation could not be completed.",
    },
    "cli.error.invalid_format": {
        Language.ES: "Valor de --format no soportado: '{value}'. Elige uno de: {choices}",
        Language.EN: "Unsupported --format value '{value}'. Choose one of: {choices}",
    },
    "cli.error.invalid_report": {
        Language.ES: "Valor(es) de --report no soportado(s): {values}. Elige entre: {choices}",
        Language.EN: "Unsupported --report value(s): {values}. Choose from: {choices}",
    },
    "cli.error.invalid_language": {
        Language.ES: "Valor de --language no soportado: '{value}'. Elige 'es' o 'en'.",
        Language.EN: "Unsupported --language value: '{value}'. Choose 'es' or 'en'.",
    },
    "cli.error.no_files_found": {
        Language.ES: "No se encontraron archivos de log soportados en la ruta seleccionada.",
        Language.EN: "No supported log files were found in the selected path.",
    },
    "cli.progress.starting": {
        Language.ES: "Iniciando análisis...",
        Language.EN: "Starting analysis...",
    },
    "cli.progress.processing": {
        Language.ES: "Procesando {file}: {lines} líneas",
        Language.EN: "Processing {file}: {lines} lines",
    },
    "cli.reports_written_header": {
        Language.ES: "Reportes generados:",
        Language.EN: "Reports written:",
    },
    # --- Console reporter ------------------------------------------------------------
    "console.header.exec_summary": {
        Language.ES: "Hebron Log Analyzer — Resumen ejecutivo",
        Language.EN: "Hebron Log Analyzer — Executive Summary",
    },
    "console.label.files_processed": {
        Language.ES: "Archivos procesados",
        Language.EN: "Files processed",
    },
    "console.label.bytes_processed": {
        Language.ES: "Bytes procesados",
        Language.EN: "Bytes processed",
    },
    "console.label.total_lines": {Language.ES: "Líneas totales", Language.EN: "Total lines"},
    "console.label.processing_time": {
        Language.ES: "Tiempo de procesamiento",
        Language.EN: "Processing time",
    },
    "console.label.anonymization_enabled": {
        Language.ES: "Anonimización de IP: activada",
        Language.EN: "IP anonymization: enabled",
    },
    "console.title.parsing_quality": {
        Language.ES: "Calidad del procesamiento",
        Language.EN: "Parsing Quality",
    },
    "console.col.metric": {Language.ES: "Métrica", Language.EN: "Metric"},
    "console.col.value": {Language.ES: "Valor", Language.EN: "Value"},
    "console.row.parsed_lines": {
        Language.ES: "Líneas interpretadas",
        Language.EN: "Parsed lines",
    },
    "console.row.unparsed_lines": {
        Language.ES: "Líneas no interpretadas",
        Language.EN: "Unparsed lines",
    },
    "console.row.success_rate": {
        Language.ES: "Tasa de éxito",
        Language.EN: "Success rate",
    },
    "console.row.via": {Language.ES: "  vía {parser}", Language.EN: "  via {parser}"},
    "console.title.severity_distribution": {
        Language.ES: "Distribución por severidad",
        Language.EN: "Severity Distribution",
    },
    "console.col.severity": {Language.ES: "Severidad", Language.EN: "Severity"},
    "console.col.count": {Language.ES: "Cantidad", Language.EN: "Count"},
    "console.title.top_events": {
        Language.ES: "Eventos más frecuentes",
        Language.EN: "Top Event Signatures",
    },
    "console.col.occurrences": {Language.ES: "Ocurrencias", Language.EN: "Occurrences"},
    "console.col.message": {Language.ES: "Mensaje", Language.EN: "Message"},
    "console.title.top_ips": {
        Language.ES: "Direcciones IP principales",
        Language.EN: "Top IP Addresses",
    },
    "console.col.address": {Language.ES: "Dirección", Language.EN: "Address"},
    "console.col.classification": {
        Language.ES: "Clasificación",
        Language.EN: "Classification",
    },
    "console.title.heuristic_findings": {
        Language.ES: "Hallazgos heurísticos (requieren validación)",
        Language.EN: "Heuristic Findings (requires validation)",
    },
    "console.col.rule": {Language.ES: "Regla", Language.EN: "Rule"},
    "console.col.confidence": {Language.ES: "Confianza", Language.EN: "Confidence"},
    "console.col.evidence": {Language.ES: "Evidencia", Language.EN: "Evidence"},
    "console.col.related_ips": {Language.ES: "IPs relacionadas", Language.EN: "Related IPs"},
    "console.no_findings": {
        Language.ES: "Sin hallazgos heurísticos en esta ejecución.",
        Language.EN: "No heuristic findings for this run.",
    },
    "console.methodology_note": {
        Language.ES: (
            "Los hallazgos heurísticos no son prueba de actividad maliciosa y deben "
            "validarse en contexto."
        ),
        Language.EN: (
            "Heuristic findings are not proof of malicious activity and must be "
            "validated in context."
        ),
    },
    "console.warning_prefix": {Language.ES: "Advertencia:", Language.EN: "Warning:"},
    "console.title.reports_written": {
        Language.ES: "Reportes generados",
        Language.EN: "Reports written",
    },
    # --- CSV headers -----------------------------------------------------------------
    "csv.summary.metric": {Language.ES: "metrica", Language.EN: "metric"},
    "csv.summary.value": {Language.ES: "valor", Language.EN: "value"},
    "csv.severity.severity": {Language.ES: "severidad", Language.EN: "severity"},
    "csv.severity.count": {Language.ES: "cantidad", Language.EN: "count"},
    "csv.events.signature_id": {Language.ES: "id_firma", Language.EN: "signature_id"},
    "csv.events.normalized_message": {
        Language.ES: "mensaje_normalizado",
        Language.EN: "normalized_message",
    },
    "csv.events.occurrences": {Language.ES: "ocurrencias", Language.EN: "occurrences"},
    "csv.events.severity": {Language.ES: "severidad", Language.EN: "severity"},
    "csv.events.first_seen": {Language.ES: "primera_vez", Language.EN: "first_seen"},
    "csv.events.last_seen": {Language.ES: "ultima_vez", Language.EN: "last_seen"},
    "csv.events.affected_files": {
        Language.ES: "archivos_afectados",
        Language.EN: "affected_files",
    },
    "csv.events.related_ips": {Language.ES: "ips_relacionadas", Language.EN: "related_ips"},
    "csv.ips.address": {Language.ES: "direccion", Language.EN: "address"},
    "csv.ips.classification": {Language.ES: "clasificacion", Language.EN: "classification"},
    "csv.ips.occurrences": {Language.ES: "ocurrencias", Language.EN: "occurrences"},
    "csv.ips.first_seen": {Language.ES: "primera_vez", Language.EN: "first_seen"},
    "csv.ips.last_seen": {Language.ES: "ultima_vez", Language.EN: "last_seen"},
    "csv.ips.related_severities": {
        Language.ES: "severidades_relacionadas",
        Language.EN: "related_severities",
    },
    "csv.ips.related_event_signatures": {
        Language.ES: "firmas_relacionadas",
        Language.EN: "related_event_signatures",
    },
    "csv.heuristics.rule_id": {Language.ES: "id_regla", Language.EN: "rule_id"},
    "csv.heuristics.title": {Language.ES: "titulo", Language.EN: "title"},
    "csv.heuristics.severity": {Language.ES: "severidad", Language.EN: "severity"},
    "csv.heuristics.confidence": {Language.ES: "confianza", Language.EN: "confidence"},
    "csv.heuristics.evidence_count": {
        Language.ES: "cantidad_evidencia",
        Language.EN: "evidence_count",
    },
    "csv.heuristics.related_ips": {Language.ES: "ips_relacionadas", Language.EN: "related_ips"},
    "csv.heuristics.related_events": {
        Language.ES: "eventos_relacionados",
        Language.EN: "related_events",
    },
    "csv.heuristics.first_seen": {Language.ES: "primera_vez", Language.EN: "first_seen"},
    "csv.heuristics.last_seen": {Language.ES: "ultima_vez", Language.EN: "last_seen"},
    "csv.heuristics.recommendation": {
        Language.ES: "recomendacion",
        Language.EN: "recommendation",
    },
    "csv.heuristics.false_positive_note": {
        Language.ES: "nota_falsos_positivos",
        Language.EN: "false_positive_note",
    },
    "csv.http.category": {Language.ES: "categoria", Language.EN: "category"},
    "csv.http.key": {Language.ES: "clave", Language.EN: "key"},
    "csv.http.count": {Language.ES: "cantidad", Language.EN: "count"},
    # --- HTML report -----------------------------------------------------------------
    "html.doc.title": {
        Language.ES: "Hebron Log Analyzer — Informe de análisis",
        Language.EN: "Hebron Log Analyzer — Analysis Report",
    },
    "html.tagline": {
        Language.ES: "Análisis local de logs para desarrolladores, soporte TI y ciberseguridad defensiva.",
        Language.EN: "Local-first log analysis for developers, IT support and defensive security.",
    },
    "html.badge.generated": {Language.ES: "Generado {date}", Language.EN: "Generated {date}"},
    "html.badge.anonymized": {
        Language.ES: "Anonimización de IP activada",
        Language.EN: "IP anonymization enabled",
    },
    "html.section.what_is_this.title": {
        Language.ES: "¿Qué hace este analizador?",
        Language.EN: "What does this analyzer do?",
    },
    "html.section.what_is_this.body": {
        Language.ES: (
            "Hebron Log Analyzer procesa tus archivos de log de forma completamente "
            "local: extrae eventos individuales, agrupa los mensajes repetidos aunque "
            "cambien valores como fechas o direcciones IP, y calcula estadísticas sobre "
            "severidades, direcciones IP y códigos HTTP. A partir de esos datos, "
            "identifica patrones que merecen una revisión humana — por ejemplo, muchos "
            "intentos de inicio de sesión fallidos desde la misma IP. Esta herramienta "
            "no confirma ataques ni incidentes de seguridad: solo señala patrones para "
            "que una persona los valide. Tampoco realiza escaneos de red ni conexiones "
            "externas de ningún tipo; todo el análisis ocurre en tu propio equipo."
        ),
        Language.EN: (
            "Hebron Log Analyzer processes your log files entirely on your local "
            "machine: it extracts individual events, groups repeated messages even "
            "when values like timestamps or IP addresses differ, and computes "
            "statistics on severities, IP addresses, and HTTP codes. From that data, "
            "it flags patterns worth a human review — for example, many failed login "
            "attempts from the same IP. This tool does not confirm attacks or security "
            "incidents: it only surfaces patterns for a person to validate. It also "
            "performs no network scanning or external connections of any kind; all "
            "analysis happens on your own machine."
        ),
    },
    "html.section.exec_summary.title": {
        Language.ES: "Resumen ejecutivo",
        Language.EN: "Executive Summary",
    },
    "html.section.how_to_read.title": {
        Language.ES: "Cómo interpretar este reporte",
        Language.EN: "How to interpret this report",
    },
    "html.section.how_to_read.body": {
        Language.ES: (
            "Las severidades indican la importancia relativa de cada evento: "
            "<strong>INFO</strong> es información normal de funcionamiento; "
            "<strong>ADVERTENCIA</strong> señala algo inusual pero no necesariamente "
            "grave; <strong>ERROR</strong> indica que algo falló; <strong>CRÍTICO</strong> "
            "indica una falla grave que probablemente requiere atención; y "
            "<strong>DESCONOCIDO</strong> significa que la línea no incluía una "
            "severidad explícita reconocible. Un <em>hallazgo heurístico</em> es un "
            "patrón detectado mediante reglas simples y transparentes (por ejemplo, "
            "muchos fallos de autenticación desde la misma IP en poco tiempo), no una "
            "conclusión definitiva. La <em>evidencia</em> es la cantidad de líneas de "
            "log que sustentan ese patrón, y la <em>confianza</em> es una estimación "
            "cualitativa de qué tan fuerte es la señal, no una probabilidad exacta. "
            "En todos los casos, un hallazgo heurístico siempre requiere validación "
            "humana en el contexto real del sistema antes de tomar cualquier acción."
        ),
        Language.EN: (
            "Severities indicate the relative importance of each event: "
            "<strong>INFO</strong> is normal operational information; "
            "<strong>WARNING</strong> flags something unusual but not necessarily "
            "serious; <strong>ERROR</strong> means something failed; "
            "<strong>CRITICAL</strong> indicates a serious failure that likely needs "
            "attention; and <strong>UNKNOWN</strong> means the line did not include a "
            "recognizable explicit severity. A <em>heuristic finding</em> is a pattern "
            "detected through simple, transparent rules (for example, many "
            "authentication failures from the same IP in a short time), not a "
            "definitive conclusion. <em>Evidence</em> is the number of log lines "
            "backing that pattern, and <em>confidence</em> is a qualitative estimate "
            "of how strong the signal is, not an exact probability. In every case, a "
            "heuristic finding always requires human validation in the system's real "
            "context before any action is taken."
        ),
    },
    "html.metric.files_processed": {
        Language.ES: "Archivos procesados",
        Language.EN: "Files processed",
    },
    "html.metric.total_lines": {Language.ES: "Líneas totales", Language.EN: "Total lines"},
    "html.metric.parse_success_rate": {
        Language.ES: "Tasa de éxito del análisis",
        Language.EN: "Parse success rate",
    },
    "html.metric.bytes_processed": {
        Language.ES: "Bytes procesados",
        Language.EN: "Bytes processed",
    },
    "html.metric.processing_time": {
        Language.ES: "Tiempo de procesamiento",
        Language.EN: "Processing time",
    },
    "html.metric.heuristic_findings": {
        Language.ES: "Hallazgos heurísticos",
        Language.EN: "Heuristic findings",
    },
    "html.section.parsing_quality.title": {
        Language.ES: "Calidad del procesamiento",
        Language.EN: "Parsing Quality",
    },
    "html.table.metric": {Language.ES: "Métrica", Language.EN: "Metric"},
    "html.table.value": {Language.ES: "Valor", Language.EN: "Value"},
    "html.row.parsed_lines": {Language.ES: "Líneas interpretadas", Language.EN: "Parsed lines"},
    "html.row.unparsed_lines": {
        Language.ES: "Líneas no interpretadas",
        Language.EN: "Unparsed lines",
    },
    "html.row.events_without_timestamp": {
        Language.ES: "Eventos sin timestamp",
        Language.EN: "Events without timestamp",
    },
    "html.row.via": {Language.ES: "vía {parser}", Language.EN: "via {parser}"},
    "html.unparsed_samples.summary": {
        Language.ES: "Muestras de líneas no interpretadas ({count} mostradas, truncadas)",
        Language.EN: "Unparsed line samples ({count} shown, truncated)",
    },
    "html.section.severity_distribution.title": {
        Language.ES: "Distribución por severidad",
        Language.EN: "Severity Distribution",
    },
    "html.empty.no_severity": {
        Language.ES: "No hay datos de severidad disponibles.",
        Language.EN: "No severity data available.",
    },
    "html.section.timeline.title": {Language.ES: "Línea de tiempo", Language.EN: "Timeline"},
    "html.timeline.bucketed_by": {
        Language.ES: "Agrupado por {interval}",
        Language.EN: "Bucketed by {interval}",
    },
    "html.empty.no_timeline": {
        Language.ES: "No se encontraron eventos con timestamp para construir una línea de tiempo.",
        Language.EN: "No timestamped events were found to build a timeline.",
    },
    "html.section.top_events.title": {
        Language.ES: "Eventos más frecuentes",
        Language.EN: "Top Event Signatures",
    },
    "html.table.occurrences": {Language.ES: "Ocurrencias", Language.EN: "Occurrences"},
    "html.table.severity": {Language.ES: "Severidad", Language.EN: "Severity"},
    "html.table.normalized_message": {
        Language.ES: "Mensaje normalizado",
        Language.EN: "Normalized message",
    },
    "html.table.sample": {Language.ES: "Muestra", Language.EN: "Sample"},
    "html.legend.markers.title": {
        Language.ES: "¿Qué significan los marcadores como <NUM> o <IP>?",
        Language.EN: "What do markers like <NUM> or <IP> mean?",
    },
    "html.legend.markers.intro": {
        Language.ES: (
            "Para agrupar mensajes repetidos aunque cambien sus valores concretos, este "
            "reporte reemplaza las partes variables de un mensaje por un marcador entre "
            "signos de menor/mayor que. Por ejemplo, dos líneas que solo difieren en la "
            "IP o la hora se agrupan bajo el mismo mensaje normalizado. Estos son los "
            "marcadores más comunes:"
        ),
        Language.EN: (
            "To group repeated messages even when their concrete values change, this "
            "report replaces the variable parts of a message with a marker in angle "
            "brackets. For example, two lines that only differ in their IP or "
            "timestamp are grouped under the same normalized message. These are the "
            "most common markers:"
        ),
    },
    "html.empty.no_events": {
        Language.ES: "No se generaron firmas de eventos.",
        Language.EN: "No event signatures were produced.",
    },
    "html.section.top_ips.title": {
        Language.ES: "Direcciones IP principales",
        Language.EN: "Top IP Addresses",
    },
    "html.table.address": {Language.ES: "Dirección", Language.EN: "Address"},
    "html.table.classification": {Language.ES: "Clasificación", Language.EN: "Classification"},
    "html.table.first_seen": {Language.ES: "Primera vez", Language.EN: "First seen"},
    "html.table.last_seen": {Language.ES: "Última vez", Language.EN: "Last seen"},
    "html.empty.no_ips": {
        Language.ES: "No se encontraron direcciones IP en los logs analizados.",
        Language.EN: "No IP addresses were found in the analyzed logs.",
    },
    "html.section.http_stats.title": {
        Language.ES: "Estadísticas HTTP",
        Language.EN: "HTTP Statistics",
    },
    "html.table.status_code": {Language.ES: "Código de estado", Language.EN: "Status code"},
    "html.table.count": {Language.ES: "Cantidad", Language.EN: "Count"},
    "html.label.by_class": {Language.ES: "Por clase:", Language.EN: "By class:"},
    "html.label.by_method": {Language.ES: "Por método:", Language.EN: "By method:"},
    "html.empty.no_http": {
        Language.ES: "No se encontraron datos de solicitudes HTTP en los logs analizados.",
        Language.EN: "No HTTP request data was found in the analyzed logs.",
    },
    "html.section.heuristics.title": {
        Language.ES: "Hallazgos heurísticos",
        Language.EN: "Heuristic Findings",
    },
    "html.notice.methodology": {
        Language.ES: (
            "Los hallazgos heurísticos no son prueba de actividad maliciosa y deben "
            "validarse en contexto."
        ),
        Language.EN: (
            "Heuristic findings are not proof of malicious activity and must be "
            "validated in context."
        ),
    },
    "html.table.rule": {Language.ES: "Regla", Language.EN: "Rule"},
    "html.table.confidence": {Language.ES: "Confianza", Language.EN: "Confidence"},
    "html.table.evidence": {Language.ES: "Evidencia", Language.EN: "Evidence"},
    "html.table.related_ips": {Language.ES: "IPs relacionadas", Language.EN: "Related IPs"},
    "html.table.recommendation": {Language.ES: "Recomendación", Language.EN: "Recommendation"},
    "html.empty.no_findings": {
        Language.ES: "Sin hallazgos heurísticos en esta ejecución.",
        Language.EN: "No heuristic findings for this run.",
    },
    "html.section.files.title": {
        Language.ES: "Archivos procesados",
        Language.EN: "Files Processed",
    },
    "html.table.file": {Language.ES: "Archivo", Language.EN: "File"},
    "html.table.entries": {Language.ES: "Entradas", Language.EN: "Entries"},
    "html.empty.no_files": {
        Language.ES: "No se procesó ningún archivo con éxito.",
        Language.EN: "No files were successfully processed.",
    },
    "html.section.methodology.title": {Language.ES: "Metodología", Language.EN: "Methodology"},
    "html.section.methodology.body": {
        Language.ES: (
            "Hebron Log Analyzer procesa cada archivo línea por línea, usando un "
            "detector de formato automático que evalúa una pequeña muestra de líneas "
            "contra cada parser registrado y recurre a un parser de texto genérico "
            "cuando ningún formato coincide con suficiente confianza. Los mensajes "
            "equivalentes se agrupan reemplazando datos variables (timestamps, "
            "direcciones IP, identificadores, duraciones) por marcadores antes de "
            "generar el hash de una firma estable. Las reglas heurísticas aplican "
            "umbrales fijos y documentados (ver <code>docs/security-and-privacy.md</code>) "
            "para resaltar patrones que ameritan una revisión humana."
        ),
        Language.EN: (
            "Hebron Log Analyzer parses each file line by line, using an automatic "
            "format detector that scores a small sample of lines against each "
            "registered parser and falls back to a generic text parser when no "
            "format matches with sufficient confidence. Equivalent messages are "
            "grouped by replacing variable data (timestamps, IP addresses, "
            "identifiers, durations) with placeholders before hashing the result "
            "into a stable signature. Heuristic rules apply fixed, documented "
            "thresholds (see <code>docs/security-and-privacy.md</code>) to surface "
            "patterns worth a human review."
        ),
    },
    "html.section.limitations.title": {
        Language.ES: "Limitaciones",
        Language.EN: "Limitations",
    },
    "html.section.privacy.title": {Language.ES: "Privacidad", Language.EN: "Privacy Notice"},
    "html.privacy.notice": {
        Language.ES: "Analiza únicamente archivos de log que te pertenezcan o que estés autorizado a revisar.",
        Language.EN: "Only analyze log files you own or are authorized to review.",
    },
    "html.privacy.point_local": {
        Language.ES: (
            "El análisis se ejecuta por completo en tu equipo: ningún contenido del "
            "log se envía a internet ni a ningún servicio externo."
        ),
        Language.EN: (
            "Analysis runs entirely on your machine: no log content is ever sent to "
            "the internet or to any external service."
        ),
    },
    "html.privacy.point_anonymize": {
        Language.ES: (
            "<code>--anonymize</code> reduce la exposición directa de direcciones IP "
            "reemplazándolas por alias estables — no es anonimización criptográfica "
            "irreversible."
        ),
        Language.EN: (
            "<code>--anonymize</code> reduces direct exposure of IP addresses by "
            "replacing them with stable aliases — it is not irreversible cryptographic "
            "anonymization."
        ),
    },
    "html.privacy.point_other_data": {
        Language.ES: (
            "El log original puede seguir conteniendo otros datos sensibles "
            "(credenciales, nombres, correos, rutas internas) que esta herramienta no "
            "detecta ni elimina."
        ),
        Language.EN: (
            "The original log may still contain other sensitive data (credentials, "
            "names, emails, internal paths) that this tool does not detect or remove."
        ),
    },
    "html.privacy.point_review": {
        Language.ES: ("Revisa este reporte completo antes de compartirlo fuera de tu equipo."),
        Language.EN: ("Review this entire report before sharing it outside your machine."),
    },
    "html.privacy.point_anonymized_active": {
        Language.ES: (
            "La anonimización de IP estuvo <strong>activa</strong> en esta ejecución: "
            "las direcciones reales fueron reemplazadas por alias como "
            "<code>IP-001</code> en todo este reporte."
        ),
        Language.EN: (
            "IP anonymization was <strong>active</strong> for this run: real "
            "addresses were replaced with aliases like <code>IP-001</code> throughout "
            "this report."
        ),
    },
    "html.privacy.samples_note": {
        Language.ES: (
            "Las muestras de mensajes mostradas en este reporte están truncadas y "
            "limitadas en cantidad por diseño."
        ),
        Language.EN: (
            "Message samples shown in this report are truncated and limited in number by design."
        ),
    },
    "html.footer": {
        Language.ES: (
            "Generado por Hebron Log Analyzer · versión de esquema {schema_version} · "
            "el reporte es autocontenido, no carga recursos externos."
        ),
        Language.EN: (
            "Generated by Hebron Log Analyzer · schema version {schema_version} · "
            "report is self-contained, no external resources are loaded."
        ),
    },
}

# Limitation bullet points, kept as an ordered list per language.
LIMITATIONS: dict[Language, tuple[str, ...]] = {
    Language.ES: (
        "La detección de formato es heurística y por archivo; archivos que mezclan "
        "varios formatos pueden terminar bajo el parser genérico.",
        "El parseo de timestamps sin año explícito (por ejemplo, syslog clásico) "
        "asume el año actual.",
        "Los hallazgos heurísticos reflejan umbrales fijos y no sustituyen una "
        "investigación de seguridad completa.",
        "Este reporte no realiza búsquedas GeoIP, llamadas de red ni ningún tipo de "
        "escaneo activo.",
    ),
    Language.EN: (
        "Format detection is heuristic and file-scoped; files mixing multiple "
        "formats may fall back to generic parsing.",
        "Timestamp parsing without an explicit year (e.g. classic syslog) assumes "
        "the current year.",
        "Heuristic findings reflect fixed thresholds and are not a substitute for a "
        "full security investigation.",
        "This report does not perform GeoIP lookups, network calls, or any form of "
        "active scanning.",
    ),
}


def translate(key: str, language: Language, **kwargs: object) -> str:
    """Resolve ``key`` to its localized string for ``language``, formatting placeholders."""
    try:
        template = _UI[key][language]
    except KeyError as exc:
        raise KeyError(f"Missing localization for key={key!r} language={language!r}") from exc
    return template.format(**kwargs) if kwargs else template


def _detail_after(message: str, prefix: str) -> str | None:
    """Return an unchanged technical detail following a stable internal prefix."""
    if not message.startswith(prefix):
        return None
    return message.removeprefix(prefix)


def localize_cli_error(error: HebronLogAnalyzerError, language: Language) -> str:
    """Translate a domain failure for display at the CLI boundary.

    Internal exception messages stay language-neutral. Paths, format names,
    option values, and other technical details are interpolated unchanged.
    """
    if error.localization_key is not None:
        return translate(error.localization_key, language, **error.localization_context)

    message = str(error)
    if isinstance(error, FileAccessError):
        path = _detail_after(message, "The input path does not exist: ")
        if path is not None:
            return translate("cli.error.input_path_missing", language, path=path)
        if "insufficient permissions" in message:
            return translate("cli.error.insufficient_permissions", language)
        output_dir = _detail_after(
            message, "The report could not be written to the selected output directory: "
        )
        if output_dir is not None:
            return translate("cli.error.invalid_output_directory", language, output_dir=output_dir)
        path = _detail_after(message, "The file could not be read: ")
        if path is not None:
            return translate("cli.error.read_failure_path", language, path=path)
        return translate("cli.error.read_failure", language)

    if isinstance(error, UnsupportedFormatError):
        format_name = _detail_after(message, "Unsupported log format requested: ")
        if format_name is not None:
            return translate("cli.error.unsupported_format", language, format=format_name)
        return translate("cli.error.no_compatible_logs", language)

    if isinstance(error, InvalidConfigurationError):
        return translate("cli.error.invalid_configuration", language)

    if isinstance(error, ReportGenerationError):
        output_dir = _detail_after(
            message, "The report could not be written to the selected output directory: "
        )
        if output_dir is not None:
            return translate(
                "cli.error.report_generation_directory", language, output_dir=output_dir
            )
        return translate("cli.error.report_generation", language)

    if isinstance(error, AnalysisCancelledError):
        return translate("cli.error.analysis_cancelled", language)

    return translate("cli.error.operation_failed", language)


def limitations(language: Language) -> tuple[str, ...]:
    """Return the ordered limitation bullet points for ``language``."""
    return LIMITATIONS[language]


# Normalization placeholder legend: (marker, description) pairs, in display order.
MARKER_LEGEND: dict[Language, tuple[tuple[str, str], ...]] = {
    Language.ES: (
        ("<NUM>", "Un número (contador, código, identificador numérico, etc.)."),
        ("<IP>", "Una dirección IPv4 o IPv6."),
        ("<VALUE>", 'Un valor identificado junto a una palabra clave como "user" o "account".'),
        ("<TIMESTAMP>", "Una fecha u hora en cualquiera de los formatos reconocidos."),
        ("<DURATION>", 'Una duración (por ejemplo, "1250 ms" o "3 seconds").'),
        ("<PORT>", "Un número de puerto de red."),
    ),
    Language.EN: (
        ("<NUM>", "A number (counter, code, numeric identifier, etc.)."),
        ("<IP>", "An IPv4 or IPv6 address."),
        ("<VALUE>", 'A value identified next to a keyword such as "user" or "account".'),
        ("<TIMESTAMP>", "A date or time in any of the recognized formats."),
        ("<DURATION>", 'A duration (e.g. "1250 ms" or "3 seconds").'),
        ("<PORT>", "A network port number."),
    ),
}


def marker_legend(language: Language) -> tuple[tuple[str, str], ...]:
    """Return the ordered (marker, description) legend entries for ``language``."""
    return MARKER_LEGEND[language]


# ---------------------------------------------------------------------------
# Heuristic finding text (title / description / recommendation / note)
# ---------------------------------------------------------------------------

HeuristicTextKind = str  # "title" | "description" | "recommendation" | "false_positive_note"

_HEURISTIC_TEXT: dict[str, dict[Language, dict[str, str]]] = {
    "repeated-auth-failures": {
        Language.ES: {
            "title": "Fallos de autenticación repetidos",
            "description": (
                "Se observaron múltiples mensajes de fallo de autenticación desde la "
                "misma dirección IP dentro del período analizado."
            ),
            "recommendation": (
                "Revisa los logs de autenticación de estas IPs y confirma si los "
                "intentos son legítimos, automatizados o un posible patrón de fuerza "
                "bruta."
            ),
            "false_positive_note": (
                "Este patrón también puede deberse a clientes automatizados "
                "legítimos, direcciones IP compartidas (NAT/proxies), o "
                "comportamiento de reintento esperado."
            ),
        },
        Language.EN: {
            "title": "Repeated authentication failures",
            "description": (
                "Multiple authentication failure messages were observed from the "
                "same IP address within the analyzed period."
            ),
            "recommendation": (
                "Review authentication logs for these IPs and confirm whether the "
                "attempts are legitimate, automated, or potentially a brute-force "
                "pattern."
            ),
            "false_positive_note": (
                "This pattern may also result from legitimate automated clients, "
                "shared IP addresses (NAT/proxies), or expected retry behavior."
            ),
        },
    },
    "http-5xx-spike": {
        Language.ES: {
            "title": "Pico de errores HTTP 5xx",
            "description": (
                "{server_errors} de {total} respuestas HTTP ({ratio}) fueron errores "
                "de servidor (5xx)."
            ),
            "recommendation": (
                "Investiga la salud de la aplicación o infraestructura durante este "
                "período; un pico de 5xx suele indicar una falla de backend o "
                "sobrecarga."
            ),
            "false_positive_note": (
                "Este patrón también puede deberse a clientes automatizados "
                "legítimos, direcciones IP compartidas (NAT/proxies), o "
                "comportamiento de reintento esperado."
            ),
        },
        Language.EN: {
            "title": "HTTP 5xx spike",
            "description": (
                "{server_errors} of {total} HTTP responses ({ratio}) were server errors (5xx)."
            ),
            "recommendation": (
                "Investigate application or infrastructure health during this "
                "period; a 5xx spike often indicates a backend failure or overload."
            ),
            "false_positive_note": (
                "This pattern may also result from legitimate automated clients, "
                "shared IP addresses (NAT/proxies), or expected retry behavior."
            ),
        },
    },
    "repeated-404-single-ip": {
        Language.ES: {
            "title": "HTTP 404 repetidos desde una IP",
            "description": (
                "Una sola dirección IP generó una cantidad inusualmente alta de "
                "respuestas HTTP 404."
            ),
            "recommendation": (
                "Considera si esto refleja enlaces rotos, un cliente mal configurado, "
                "o comportamiento de reconocimiento/escaneo, y valida contra el "
                "tráfico esperado."
            ),
            "false_positive_note": (
                "Este patrón también puede deberse a clientes automatizados "
                "legítimos, direcciones IP compartidas (NAT/proxies), o "
                "comportamiento de reintento esperado."
            ),
        },
        Language.EN: {
            "title": "Repeated HTTP 404 from one IP",
            "description": (
                "A single IP address generated an unusually high number of HTTP 404 responses."
            ),
            "recommendation": (
                "Consider whether this reflects broken links, a misconfigured "
                "client, or reconnaissance/scanning behavior, and validate against "
                "expected traffic."
            ),
            "false_positive_note": (
                "This pattern may also result from legitimate automated clients, "
                "shared IP addresses (NAT/proxies), or expected retry behavior."
            ),
        },
    },
    "sensitive-path-probing": {
        Language.ES: {
            "title": "Sondeo de rutas sensibles",
            "description": (
                "Se observaron solicitudes repetidas hacia rutas comúnmente "
                "asociadas con archivos de configuración, paneles de administración o "
                "metadatos de control de versiones."
            ),
            "recommendation": (
                "Confirma si estas rutas son esperadas en este entorno y si el "
                "acceso a ellas debería restringirse a nivel de red o aplicación."
            ),
            "false_positive_note": (
                "Este patrón también puede deberse a clientes automatizados "
                "legítimos, direcciones IP compartidas (NAT/proxies), o "
                "comportamiento de reintento esperado."
            ),
        },
        Language.EN: {
            "title": "Sensitive path probing",
            "description": (
                "Repeated requests were observed against paths commonly associated "
                "with configuration files, admin panels, or version control "
                "metadata."
            ),
            "recommendation": (
                "Confirm whether these paths are expected in this environment and "
                "whether access to them should be restricted at the network or "
                "application layer."
            ),
            "false_positive_note": (
                "This pattern may also result from legitimate automated clients, "
                "shared IP addresses (NAT/proxies), or expected retry behavior."
            ),
        },
    },
    "critical-error-repetition": {
        Language.ES: {
            "title": "Repetición de errores críticos",
            "description": (
                "Una o más firmas de eventos de error/crítico se repitieron con "
                "frecuencia, lo cual puede indicar un problema operativo persistente."
            ),
            "recommendation": (
                "Investiga la causa raíz del error repetido y confirma si requiere "
                "atención operativa inmediata."
            ),
            "false_positive_note": (
                "La repetición por sí sola no confirma el impacto real; algunos "
                "sistemas registran el mismo error recuperable repetidamente por "
                "diseño."
            ),
        },
        Language.EN: {
            "title": "Critical error repetition",
            "description": (
                "One or more error/critical event signatures repeated frequently, "
                "which may indicate a persistent operational issue."
            ),
            "recommendation": (
                "Investigate the root cause of the repeated error and confirm "
                "whether it requires immediate operational attention."
            ),
            "false_positive_note": (
                "Repetition alone does not confirm severity impact; some systems "
                "log the same recoverable error repeatedly by design."
            ),
        },
    },
    "access-denied-repetition": {
        Language.ES: {
            "title": "Repetición de accesos denegados",
            "description": (
                "Se observaron múltiples eventos de acceso denegado, prohibido o no autorizado."
            ),
            "recommendation": (
                "Revisa los recursos e identidades afectados para confirmar si los "
                "controles de acceso funcionan como se espera o están siendo "
                "sondeados."
            ),
            "false_positive_note": (
                "Este patrón también puede deberse a clientes automatizados "
                "legítimos, direcciones IP compartidas (NAT/proxies), o "
                "comportamiento de reintento esperado."
            ),
        },
        Language.EN: {
            "title": "Access denied repetition",
            "description": (
                "Multiple access-denied, forbidden, or unauthorized events were observed."
            ),
            "recommendation": (
                "Review the affected resources and identities to confirm whether "
                "access controls are functioning as intended or being probed."
            ),
            "false_positive_note": (
                "This pattern may also result from legitimate automated clients, "
                "shared IP addresses (NAT/proxies), or expected retry behavior."
            ),
        },
    },
}


def heuristic_title(rule_id: str, language: Language) -> str:
    """Return the localized title for heuristic rule ``rule_id``."""
    return _HEURISTIC_TEXT[rule_id][language]["title"]


def heuristic_description(rule_id: str, language: Language, **kwargs: object) -> str:
    """Return the localized, formatted description for heuristic rule ``rule_id``."""
    template = _HEURISTIC_TEXT[rule_id][language]["description"]
    return template.format(**kwargs) if kwargs else template


def heuristic_recommendation(rule_id: str, language: Language) -> str:
    """Return the localized recommendation for heuristic rule ``rule_id``."""
    return _HEURISTIC_TEXT[rule_id][language]["recommendation"]


def heuristic_false_positive_note(rule_id: str, language: Language) -> str:
    """Return the localized false-positive note for heuristic rule ``rule_id``."""
    return _HEURISTIC_TEXT[rule_id][language]["false_positive_note"]
