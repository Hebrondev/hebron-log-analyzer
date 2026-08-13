import pytest

from hebron_log_analyzer.analysis.ip_analysis import classify_ip
from hebron_log_analyzer.models import IPClassification


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", IPClassification.PUBLIC),
        ("10.0.0.5", IPClassification.PRIVATE),
        ("172.16.0.1", IPClassification.PRIVATE),
        ("192.168.1.1", IPClassification.PRIVATE),
        ("127.0.0.1", IPClassification.LOOPBACK),
        ("169.254.1.1", IPClassification.LINK_LOCAL),
        ("224.0.0.1", IPClassification.MULTICAST),
        ("0.0.0.0", IPClassification.UNSPECIFIED),
        ("::1", IPClassification.LOOPBACK),
        ("2001:db8::1", IPClassification.PRIVATE),
        ("not-an-ip", IPClassification.INVALID),
    ],
)
def test_classifies_addresses(address: str, expected: IPClassification) -> None:
    assert classify_ip(address) is expected
