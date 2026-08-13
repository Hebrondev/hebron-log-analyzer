from hebron_log_analyzer.utils.sanitization import (
    escape_html,
    sanitize_for_display,
    strip_ansi_sequences,
    truncate_line,
)


def test_strip_ansi_sequences_removes_color_codes() -> None:
    text = "\x1b[31mError\x1b[0m: something failed"
    assert strip_ansi_sequences(text) == "Error: something failed"


def test_strip_ansi_sequences_removes_control_characters() -> None:
    text = "line one\x07\x00 continues"
    result = strip_ansi_sequences(text)
    assert "\x07" not in result
    assert "\x00" not in result


def test_truncate_line_leaves_short_lines_untouched() -> None:
    assert truncate_line("short", 100) == "short"


def test_truncate_line_cuts_long_lines() -> None:
    result = truncate_line("a" * 200, 50)
    assert len(result) < 200
    assert result.startswith("a" * 50)
    assert "truncated" in result


def test_sanitize_for_display_combines_both_steps() -> None:
    text = "\x1b[31m" + ("a" * 100) + "\x1b[0m"
    result = sanitize_for_display(text, 20)
    assert "\x1b" not in result
    assert "truncated" in result


def test_escape_html_neutralizes_script_tags() -> None:
    result = escape_html("<script>alert('x')</script>")
    assert "<script>" not in result
    assert "&lt;script&gt;" in result
