import json
from pathlib import Path

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions
from hebron_log_analyzer.reporting import ConsoleReporter, CsvReporter, HtmlReporter, JsonReporter

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_generate_all_four_reports(tmp_path: Path) -> None:
    engine = AnalysisEngine()
    summary = engine.analyze([FIXTURES / "sample_app.log"], AnalysisOptions(anonymize=True))

    written: list[Path] = []
    written += JsonReporter().generate(summary, tmp_path)
    written += CsvReporter().generate(summary, tmp_path)
    written += HtmlReporter().generate(summary, tmp_path)

    for path in written:
        assert path.exists()
        assert path.stat().st_size > 0

    json_data = json.loads((tmp_path / "analysis.json").read_text(encoding="utf-8"))
    assert json_data["anonymized"] is True

    html_content = (tmp_path / "analysis.html").read_text(encoding="utf-8")
    assert "IP-001" in html_content or "IP anonymization enabled" in html_content
    assert "198.51.100.23" not in html_content

    # Console reporter should not raise given a fully populated summary.
    ConsoleReporter().render(summary, tuple(written))
