from hebron_log_analyzer.analysis.ip_analysis import extract_ip_addresses


def test_extracts_ipv4_addresses() -> None:
    text = "Connection from 192.168.1.30 to 10.0.0.1 refused"
    assert extract_ip_addresses(text) == ("192.168.1.30", "10.0.0.1")


def test_extracts_ipv6_addresses() -> None:
    text = "Connection from 2001:db8::1 established"
    assert extract_ip_addresses(text) == ("2001:db8::1",)


def test_ignores_invalid_looking_ips() -> None:
    text = "Version 999.999.999.999 is not a real address"
    assert extract_ip_addresses(text) == ()


def test_deduplicates_while_preserving_order() -> None:
    text = "192.168.1.1 talked to 192.168.1.2 then back to 192.168.1.1"
    assert extract_ip_addresses(text) == ("192.168.1.1", "192.168.1.2")


def test_no_ip_in_plain_text() -> None:
    assert extract_ip_addresses("Nothing to see here") == ()
