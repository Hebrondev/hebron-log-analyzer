"""Centralized, adjustable configuration for analysis thresholds and limits.

Keeping these values in one module makes the heuristic engine's behavior
transparent and easy to tune without hunting through the codebase.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_ENCODING = "utf-8"
DEFAULT_TOP_N = 10
DEFAULT_SAMPLE_SIZE = 5
MAX_LINE_LENGTH = 4000
MAX_SAMPLES_PER_SIGNATURE = 5
MAX_UNPARSED_SAMPLES = 20

SENSITIVE_PATHS: tuple[str, ...] = (
    "/.env",
    "/wp-admin",
    "/phpmyadmin",
    "/.git",
    "/admin",
    "/login",
    "/config",
    "/backup",
)

ACCESS_DENIED_PHRASES: tuple[str, ...] = (
    "access denied",
    "permission denied",
    "unauthorized",
    "forbidden",
    "authentication failed",
)


@dataclass(frozen=True, slots=True)
class HeuristicThresholds:
    """Thresholds used by the heuristic rule engine.

    All values can be overridden by callers that build a custom
    :class:`~hebron_log_analyzer.analysis.heuristics.HeuristicEngine`.
    """

    auth_failure_min_occurrences: int = 5
    auth_failure_window_minutes: int = 10
    http_5xx_spike_min_occurrences: int = 10
    http_5xx_spike_ratio: float = 0.2
    repeated_404_min_occurrences: int = 15
    sensitive_path_min_occurrences: int = 3
    critical_repetition_min_occurrences: int = 5
    access_denied_min_occurrences: int = 5


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Top-level, immutable application configuration."""

    heuristics: HeuristicThresholds = field(default_factory=HeuristicThresholds)
    sensitive_paths: tuple[str, ...] = SENSITIVE_PATHS
    access_denied_phrases: tuple[str, ...] = ACCESS_DENIED_PHRASES
    max_line_length: int = MAX_LINE_LENGTH
    max_samples_per_signature: int = MAX_SAMPLES_PER_SIGNATURE
    max_unparsed_samples: int = MAX_UNPARSED_SAMPLES


DEFAULT_CONFIG = AppConfig()
