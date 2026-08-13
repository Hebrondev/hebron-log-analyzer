"""IP address extraction, classification and deterministic anonymization.

Only the standard library :mod:`ipaddress` module is used for
classification. No network requests or GeoIP lookups are ever performed.
"""

from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict

from hebron_log_analyzer.models import IPClassification

_IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])"
)

# IPv6 has many equivalent textual forms (compression with "::" anywhere in the
# address, embedded IPv4 tails, etc.). Rather than encode every valid shape in a
# single regex, this pattern captures a generous superset of hex/colon tokens and
# each candidate is then validated with ipaddress.ip_address, discarding anything
# that isn't actually a valid address (e.g. a "12:30:00"-style timestamp).
_IPV6_CANDIDATE_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:.])")


def extract_ip_addresses(text: str) -> tuple[str, ...]:
    """Extract every valid IPv4/IPv6 address found in ``text``, in order, without duplicates."""
    found: OrderedDict[str, None] = OrderedDict()
    for match in _IPV4_RE.findall(text):
        if _is_valid_ip(match):
            found.setdefault(match, None)
    for match in _IPV6_CANDIDATE_RE.findall(text):
        if _is_valid_ip(match):
            found.setdefault(match, None)
    return tuple(found.keys())


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def classify_ip(address: str) -> IPClassification:
    """Classify ``address`` using RFC-defined address ranges from :mod:`ipaddress`."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return IPClassification.INVALID

    if parsed.is_loopback:
        return IPClassification.LOOPBACK
    if parsed.is_unspecified:
        return IPClassification.UNSPECIFIED
    if parsed.is_link_local:
        return IPClassification.LINK_LOCAL
    if parsed.is_multicast:
        return IPClassification.MULTICAST
    if parsed.is_private:
        return IPClassification.PRIVATE
    if parsed.is_reserved:
        return IPClassification.RESERVED
    if parsed.is_global:
        return IPClassification.PUBLIC
    return IPClassification.RESERVED


class IPAnonymizer:
    """Assigns stable, sequential aliases (``IP-001``, ``IP-002``, ...) to IP addresses.

    Aliases are deterministic within a single analysis run: the same
    address always maps to the same alias, assigned in order of first
    appearance. The alias carries no information about the original
    address and cannot be reversed without the in-memory mapping, which is
    discarded at the end of the run.
    """

    def __init__(self) -> None:
        self._mapping: dict[str, str] = {}
        self._next_index = 1

    def anonymize(self, address: str) -> str:
        """Return the stable alias for ``address``, assigning a new one if unseen."""
        if address not in self._mapping:
            alias = f"IP-{self._next_index:03d}"
            self._mapping[address] = alias
            self._next_index += 1
        return self._mapping[address]

    def anonymize_in_text(self, text: str, addresses: tuple[str, ...]) -> str:
        """Replace every occurrence of ``addresses`` found in ``text`` with their alias."""
        result = text
        for address in addresses:
            result = result.replace(address, self.anonymize(address))
        return result

    def anonymize_known_in_text(self, text: str) -> str:
        """Replace any already-registered address found in ``text`` with its alias.

        Unlike :meth:`anonymize_in_text`, this never registers new
        addresses; it is used to scrub free-form sample text without risking
        false-positive matches on unrelated numeric substrings.
        """
        if not self._mapping:
            return text
        result = text
        for address in sorted(self._mapping, key=len, reverse=True):
            if address in result:
                result = result.replace(address, self._mapping[address])
        return result
