"""Integration coverage for the real IPAnonymizer ordering used by AnalysisEngine.

Files are read in an order that does NOT match the chronological (first_seen)
order of the IP addresses they contain, so these tests only pass if the engine
truly sorts aliases by first_seen (with an address-string tie-break) rather
than by line/file read order.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from hebron_log_analyzer.analysis.engine import AnalysisEngine
from hebron_log_analyzer.models import AnalysisOptions, IPStatistic
from hebron_log_analyzer.reporting import CsvReporter, HtmlReporter, JsonReporter

# File A is read first but contains the chronologically LATEST addresses.
_FILE_A = (
    "2024-01-01T10:10:00Z [Test] INFO Connection from 10.0.0.20 to server\n"
    "2024-01-01T10:05:00Z [Test] INFO Connection from 10.0.0.5 to server\n"
)
# File B is read second but contains the chronologically EARLIEST addresses,
# including a first_seen tie between 10.0.0.9 and 10.0.0.1 at the same timestamp.
_FILE_B = (
    "2024-01-01T10:01:00Z [Test] INFO Connection from 10.0.0.9 to server\n"
    "2024-01-01T10:01:00Z [Test] INFO Connection from 10.0.0.1 to server\n"
)

_REAL_IPS = ("10.0.0.20", "10.0.0.5", "10.0.0.9", "10.0.0.1")
# Expected order once sorted by (first_seen, address): the 10:01:00 tie is
# broken alphabetically ("10.0.0.1" < "10.0.0.9"), followed by the later timestamps.
_EXPECTED_REAL_ORDER = ("10.0.0.1", "10.0.0.9", "10.0.0.5", "10.0.0.20")


def _make_files(tmp_path: Path) -> list[Path]:
    file_a = tmp_path / "a_read_first.log"
    file_b = tmp_path / "b_read_second.log"
    file_a.write_text(_FILE_A, encoding="utf-8")
    file_b.write_text(_FILE_B, encoding="utf-8")
    return [file_a, file_b]


def _alias_by_rank(top_ips: Sequence[IPStatistic]) -> list[str]:
    return [ip.address for ip in sorted(top_ips, key=lambda ip: int(ip.address.split("-")[1]))]


def test_alias_order_follows_first_seen_with_address_tiebreak(tmp_path: Path) -> None:
    files = _make_files(tmp_path)
    engine = AnalysisEngine()

    # Confirm the real (non-anonymized) first_seen + address ordering matches
    # what this test documents, so the anonymized assertion below is meaningful.
    plain_summary = engine.analyze(files, AnalysisOptions(anonymize=False, top_n=10))
    ordered_real = sorted(plain_summary.top_ips, key=lambda ip: (ip.first_seen, ip.address))
    assert [ip.address for ip in ordered_real] == list(_EXPECTED_REAL_ORDER)

    anon_summary = engine.analyze(files, AnalysisOptions(anonymize=True, top_n=10))
    assert _alias_by_rank(anon_summary.top_ips) == ["IP-001", "IP-002", "IP-003", "IP-004"]


def test_anonymization_is_reproducible_for_same_input(tmp_path: Path) -> None:
    files = _make_files(tmp_path)
    engine = AnalysisEngine()

    summary_1 = engine.analyze(files, AnalysisOptions(anonymize=True, top_n=10))
    summary_2 = engine.analyze(files, AnalysisOptions(anonymize=True, top_n=10))

    aliases_1 = {ip.occurrences: ip.address for ip in summary_1.top_ips}
    aliases_2 = {ip.occurrences: ip.address for ip in summary_2.top_ips}
    assert aliases_1 == aliases_2


def test_anonymization_applied_consistently_across_json_csv_html(tmp_path: Path) -> None:
    files = _make_files(tmp_path)
    engine = AnalysisEngine()
    summary = engine.analyze(files, AnalysisOptions(anonymize=True, top_n=10))

    output_dir = tmp_path / "reports"
    output_dir.mkdir()
    JsonReporter().generate(summary, output_dir)
    CsvReporter().generate(summary, output_dir)
    HtmlReporter().generate(summary, output_dir)

    json_text = (output_dir / "analysis.json").read_text(encoding="utf-8")
    json_data = json.loads(json_text)
    json_addresses = {entry["address"] for entry in json_data["top_ips"]}
    csv_content = (output_dir / "ip_statistics.csv").read_text(encoding="utf-8")
    html_content = (output_dir / "analysis.html").read_text(encoding="utf-8")

    assert json_addresses == {"IP-001", "IP-002", "IP-003", "IP-004"}
    for alias in json_addresses:
        assert alias in csv_content
        assert alias in html_content

    # The original IP addresses must not leak into any generated report.
    for real_ip in _REAL_IPS:
        assert real_ip not in json_text
        assert real_ip not in csv_content
        assert real_ip not in html_content
