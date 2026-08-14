# Cómo contribuir a Hebron Log Analyzer

Gracias por tu interés en contribuir. Este documento explica cómo preparar el entorno local,
las convenciones del proyecto y la forma de ampliar sus tres puntos principales de extensión:
parsers, reglas heurísticas y reporters.

## Preparación del entorno local

```bash
python -m venv .venv
```

```bash
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate
```

```bash
pip install -e ".[dev]"
pre-commit install
```

## Antes de abrir un pull request

Ejecuta localmente todas las comprobaciones de calidad:

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=hebron_log_analyzer --cov-report=term-missing
bandit -r src
pip check
```

Si tienes `make` disponible, también puedes ejecutar:

```bash
make check
```

Estas comprobaciones se ejecutan en CI para cada pull request en Ubuntu y Windows con
Python 3.11 y 3.12. Un pull request no podrá integrarse si alguna falla.

## Convenciones

- **Código y comentarios en inglés.** Los docstrings deben explicar el *porqué*, no repetir
  lo que ya expresa el código.
- **Type hints en todo el código.** `mypy --strict` debe completarse correctamente en `src/`.
- **Funciones y clases pequeñas y específicas.** Prefiere composición sobre herencia, salvo
  cuando la herencia sea claramente la opción más adecuada.
- **Sin abstracciones prematuras.** No agregues configuración, flags ni capas de indirección
  para una necesidad futura hipotética. Extiende el diseño cuando exista un segundo caso de
  uso concreto.
- **Los cambios de comportamiento deben incluir tests.** Los nuevos parsers, heurísticas y
  reporters requieren tests unitarios; los cambios de comportamiento end-to-end requieren
  un test de integración.

## Mensajes de commit

El proyecto recomienda seguir
[Conventional Commits](https://www.conventionalcommits.org/), aunque esta convención no se
impone mediante tooling:

```
feat: add support for CEF-formatted logs
fix: correct IPv6 extraction for compressed addresses
docs: clarify anonymization behavior in README
test: add coverage for the sensitive-path-probing heuristic
refactor: extract severity mapping into its own module
```

## Cómo agregar un parser

1. Crea `src/hebron_log_analyzer/parsers/your_format_parser.py` e implementa
   `BaseLogParser` (consulta `parsers/base.py`): define `format_id`, `display_name`,
   `_looks_like_match` (utilizado por el cálculo de confianza predeterminado) y `parse_line`.
2. `parse_line` debe devolver **siempre** un `LogEntry`, incluso para líneas que no pueda
   interpretar. En ese caso, establece `parsed_successfully=False` en lugar de lanzar una
   excepción.
3. Registra el nuevo parser en `ParserRegistry.__init__` (`parsers/registry.py`).
4. Agrega el formato a `LogFormat` en `models.py` y a las opciones de `--format` en `cli.py`.
5. Agrega tests unitarios que cubran: una línea procesada correctamente, una línea que no se
   pueda interpretar y `detect_confidence` con una muestra coincidente y otra no coincidente.
6. Documenta el formato en `docs/supported-formats.md`.

## Cómo agregar una regla heurística

1. Agrega los nuevos umbrales a `HeuristicThresholds` en `config.py`; nunca fijes un número
   mágico directamente dentro de la regla.
2. Agrega a `HeuristicEngine` (`analysis/heuristics.py`) un método que devuelva
   `HeuristicFinding | None` e inclúyelo en la tupla construida en `evaluate()`.
3. Cada hallazgo debe incluir `recommendation` y `false_positive_note`. Preséntalo como un
   indicio que debe validarse, nunca como un incidente confirmado.
4. Agrega tests unitarios que cubran tanto el caso que activa la regla como el que permanece
   por debajo del umbral.
5. Documenta la regla en el README y en `docs/security-and-privacy.md`.

## Cómo agregar un reporter

1. Implementa `BaseReporter.generate(summary, output_dir) -> tuple[Path, ...]`
   (`reporting/base.py`). Los reporters deben depender únicamente de `AnalysisSummary`, nunca
   de detalles internos del parser o del engine.
2. Si el reporter muestra texto no confiable (mensajes, muestras o direcciones IP), asegúrate
   de escaparlo o sanitizarlo correctamente para el medio de salida.
3. Regístralo entre las opciones de `--report` en la CLI (`cli.py`).
4. Agrega tests unitarios que verifiquen que la salida esté bien formada y que el contenido
   no confiable de las muestras se escape o sanitice correctamente.
5. Actualiza la sección «Reportes» del README y `docs/report-schema.md` si agregas un nuevo
   formato estructurado.

## Reporte de errores y solicitud de funcionalidades

Utiliza las plantillas de issues disponibles en `.github/ISSUE_TEMPLATE/`. Al reportar un
error, incluye un fragmento de log pequeño y completamente sintético que permita reproducirlo.
Nunca adjuntes logs reales ni datos de producción.
