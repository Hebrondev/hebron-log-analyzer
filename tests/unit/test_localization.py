import pytest

from hebron_log_analyzer.exceptions import (
    AnalysisCancelledError,
    FileAccessError,
    HebronLogAnalyzerError,
    InvalidConfigurationError,
    ReportGenerationError,
    UnsupportedFormatError,
)
from hebron_log_analyzer.localization import (
    _HEURISTIC_TEXT,
    _UI,
    confidence_label,
    heuristic_description,
    heuristic_false_positive_note,
    heuristic_recommendation,
    heuristic_title,
    limitations,
    localize_cli_error,
    severity_label,
    timeline_interval_label,
    translate,
)
from hebron_log_analyzer.models import Language, Severity


def test_every_ui_key_has_both_languages() -> None:
    missing = [
        key
        for key, catalog in _UI.items()
        if Language.ES not in catalog or Language.EN not in catalog
    ]
    assert missing == []


def test_every_heuristic_rule_has_both_languages_and_all_fields() -> None:
    required_fields = {"title", "description", "recommendation", "false_positive_note"}
    for rule_id, catalog in _HEURISTIC_TEXT.items():
        assert Language.ES in catalog, rule_id
        assert Language.EN in catalog, rule_id
        for language in (Language.ES, Language.EN):
            assert required_fields.issubset(catalog[language].keys()), (rule_id, language)


def test_every_severity_has_both_language_labels() -> None:
    for severity in Severity:
        assert severity_label(severity, Language.ES)
        assert severity_label(severity, Language.EN)


def test_translate_formats_placeholders() -> None:
    result = translate("cli.error.no_files_found", Language.ES)
    assert "log" in result.lower()


def test_translate_raises_on_unknown_key() -> None:
    with pytest.raises(KeyError):
        translate("not.a.real.key", Language.ES)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            FileAccessError("The input path does not exist: intact/path.log"),
            "La ruta de entrada no existe: intact/path.log",
        ),
        (
            FileAccessError("The file could not be read due to insufficient permissions."),
            "No hay permisos suficientes para leer el archivo o directorio.",
        ),
        (
            UnsupportedFormatError("Unsupported log format requested: custom"),
            "El formato de log no es compatible: custom",
        ),
        (InvalidConfigurationError("Invalid internal detail"), "La configuración no es válida."),
        (
            FileAccessError("The file could not be read: intact/path.log"),
            "No se pudo leer el archivo: intact/path.log",
        ),
        (
            FileAccessError(
                "The report could not be written to the selected output directory: intact/reports"
            ),
            "No se puede usar el directorio de salida seleccionado: intact/reports",
        ),
        (
            ReportGenerationError(
                "The report could not be written to the selected output directory: intact/reports"
            ),
            "No se pudo generar el reporte en el directorio de salida: intact/reports",
        ),
        (AnalysisCancelledError("Analysis cancelled by user"), "El análisis fue cancelado."),
    ],
)
def test_localize_cli_error_covers_domain_failures(
    error: HebronLogAnalyzerError, expected: str
) -> None:
    assert localize_cli_error(error, Language.ES) == expected


def test_default_language_is_spanish() -> None:
    from hebron_log_analyzer.localization import DEFAULT_LANGUAGE

    assert DEFAULT_LANGUAGE is Language.ES


def test_severity_labels_differ_between_languages_where_expected() -> None:
    assert severity_label(Severity.WARNING, Language.ES) == "ADVERTENCIA"
    assert severity_label(Severity.WARNING, Language.EN) == "WARNING"


def test_confidence_label_translates_known_values() -> None:
    assert confidence_label("medium", Language.ES) == "media"
    assert confidence_label("medium", Language.EN) == "medium"


def test_confidence_label_falls_back_to_raw_value_for_unknown() -> None:
    assert confidence_label("unusual-value", Language.ES) == "unusual-value"


def test_timeline_interval_label_translates_known_values() -> None:
    assert timeline_interval_label("hour", Language.ES) == "hora"
    assert timeline_interval_label("hour", Language.EN) == "hour"


def test_heuristic_text_helpers_return_localized_strings() -> None:
    rule_id = "repeated-auth-failures"
    assert heuristic_title(rule_id, Language.ES) != heuristic_title(rule_id, Language.EN)
    assert heuristic_description(rule_id, Language.ES)
    assert heuristic_recommendation(rule_id, Language.ES)
    assert heuristic_false_positive_note(rule_id, Language.ES)


def test_http_5xx_spike_description_formats_dynamic_values() -> None:
    rule_id = "http-5xx-spike"
    description = heuristic_description(
        rule_id, Language.ES, server_errors=10, total=40, ratio="25%"
    )
    assert "10" in description
    assert "40" in description
    assert "25%" in description


def test_limitations_are_non_empty_for_both_languages() -> None:
    assert len(limitations(Language.ES)) >= 4
    assert len(limitations(Language.EN)) >= 4
