from hebron_log_analyzer.analysis.ip_analysis import IPAnonymizer


def test_same_address_always_maps_to_same_alias() -> None:
    anonymizer = IPAnonymizer()
    first = anonymizer.anonymize("10.0.0.1")
    second = anonymizer.anonymize("10.0.0.1")
    assert first == second


def test_aliases_are_assigned_in_order_of_first_appearance() -> None:
    anonymizer = IPAnonymizer()
    assert anonymizer.anonymize("10.0.0.1") == "IP-001"
    assert anonymizer.anonymize("10.0.0.2") == "IP-002"
    assert anonymizer.anonymize("10.0.0.1") == "IP-001"


def test_anonymize_in_text_replaces_all_addresses() -> None:
    anonymizer = IPAnonymizer()
    text = "Connection from 10.0.0.1 to 10.0.0.2"
    result = anonymizer.anonymize_in_text(text, ("10.0.0.1", "10.0.0.2"))
    assert "10.0.0.1" not in result
    assert "10.0.0.2" not in result
    assert "IP-001" in result
    assert "IP-002" in result


def test_anonymize_known_in_text_does_not_register_new_addresses() -> None:
    anonymizer = IPAnonymizer()
    anonymizer.anonymize("10.0.0.1")
    result = anonymizer.anonymize_known_in_text("Traffic from 10.0.0.1 and 10.0.0.9")
    assert "IP-001" in result
    assert "10.0.0.9" in result


def test_anonymize_known_in_text_handles_overlapping_prefixes() -> None:
    anonymizer = IPAnonymizer()
    alias_short = anonymizer.anonymize("10.0.0.1")
    alias_long = anonymizer.anonymize("10.0.0.10")
    result = anonymizer.anonymize_known_in_text("10.0.0.10 then 10.0.0.1")
    assert result == f"{alias_long} then {alias_short}"
