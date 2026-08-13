# JSON Report Schema

The JSON reporter (`analysis.json`) produces a stable, versioned document intended for
scripting and integration with other tools. This document describes its structure as of
`schema_version` **1.0.0**.

## Top-level structure

```json
{
  "schema_version": "1.0.0",
  "generated_by": "hebron-log-analyzer",
  "language": "es",
  "anonymized": false,
  "summary": { "...": "..." },
  "severity_counts": [{ "key": "WARNING", "count": 6 }],
  "parser_counts": [{ "key": "Syslog", "count": 9 }],
  "source_counts": [{ "key": "sshd", "count": 3 }],
  "file_counts": [{ "key": "auth.log", "count": 9 }],
  "http_statistics": { "...": "..." },
  "timeline": [{ "bucket_start": "2024-01-01T00:00:00+00:00", "count": 9 }],
  "top_events": [{ "...": "..." }],
  "top_ips": [{ "...": "..." }],
  "heuristic_findings": [{ "...": "..." }],
  "warnings": ["..."],
  "unparsed_samples": ["..."]
}
```

## Field reference

### `schema_version`

Semantic version string identifying this document's shape. Consumers should check this field
before parsing and handle unknown major versions defensively.

### `language`

`"es"` or `"en"` — the language selected via `--language` (`es` is the default) for this run.
Narrative fields (`title`, `description`, `recommendation`, `false_positive_note` under
`heuristic_findings`) are written in this language. Technical/schema fields — `severity`,
`classification`, `rule_id`, HTTP methods/status codes — always stay in their fixed, English
technical form regardless of `language`, so scripts can rely on them unconditionally.

### `anonymized`

`true` if `--anonymize` was active for this run — every IP address in this document is an
alias (`IP-001`, ...), not a real address.

### `summary`

| Field | Type | Meaning |
|---|---|---|
| `files_processed` | integer | Number of files successfully opened and read. |
| `bytes_processed` | integer | Sum of on-disk file sizes (compressed size for `.gz` files). |
| `total_lines` | integer | Total lines read across all files. |
| `parsed_lines` | integer | Lines successfully interpreted by a parser. |
| `unparsed_lines` | integer | Lines that could not be interpreted at all. |
| `parse_success_rate` | number | `parsed_lines / total_lines * 100`, rounded to 2 decimals. |
| `start_time` / `end_time` | string (ISO 8601, UTC) | Wall-clock start/end of the analysis run. |
| `processing_duration_seconds` | number | `end_time - start_time` in seconds. |
| `first_event_time` / `last_event_time` | string \| null | Earliest/latest timestamp found among parsed entries. |
| `events_without_timestamp` | integer | Parsed entries where no timestamp could be extracted. |
| `timeline_interval` | string | `"minute"`, `"hour"`, or `"day"` — the bucket size chosen for `timeline`. |

### `severity_counts`, `parser_counts`, `source_counts`, `file_counts`

Arrays of `{ "key": <string>, "count": <integer> }`, sorted by count descending.

### `http_statistics`

```json
{
  "status_code_counts": [{ "key": 200, "count": 42 }],
  "status_class_counts": [{ "key": "2xx", "count": 42 }],
  "method_counts": [{ "key": "GET", "count": 40 }]
}
```

### `timeline`

Array of `{ "bucket_start": <ISO 8601 string>, "count": <integer> }`, ordered chronologically.
The bucket size is given by `summary.timeline_interval`.

### `top_events`

Up to `--top` entries, sorted by occurrence count descending:

| Field | Type | Meaning |
|---|---|---|
| `signature_id` | string | Stable identifier derived from the normalized message. |
| `normalized_message` | string | The message with variable data replaced by placeholders (`<IP>`, `<TIMESTAMP>`, `<DURATION>`, `<VALUE>`, `<NUM>`, ...). |
| `occurrences` | integer | Number of entries grouped under this signature. |
| `severity` | string | The most frequent severity among grouped entries. |
| `first_seen` / `last_seen` | string \| null | ISO 8601 timestamps. |
| `sample_messages` | array of strings | Up to `--sample-size` original (truncated) messages. |
| `affected_files` | array of strings | File names contributing to this signature. |
| `related_ips` | array of strings | IP addresses seen in entries under this signature. |

### `top_ips`

Up to `--top` entries, sorted by occurrence count descending:

| Field | Type | Meaning |
|---|---|---|
| `address` | string | The IP address, or its alias if `anonymized` is `true`. |
| `classification` | string | One of `public`, `private`, `loopback`, `link-local`, `multicast`, `reserved`, `unspecified`, `invalid`. |
| `occurrences` | integer | Number of entries mentioning this address. |
| `first_seen` / `last_seen` | string \| null | ISO 8601 timestamps. |
| `related_severities` | array of strings | Distinct severities seen alongside this address. |
| `related_event_signatures` | array of strings | `signature_id`s this address appeared in. |

### `heuristic_findings`

| Field | Type | Meaning |
|---|---|---|
| `rule_id` | string | Stable machine-readable rule identifier (e.g. `repeated-auth-failures`). |
| `title` | string | Human-readable title. |
| `description` | string | What was observed. |
| `severity` | string | Estimated severity of the underlying pattern. |
| `confidence` | string | Qualitative confidence level (currently always `"medium"`). |
| `evidence_count` | integer | Number of log entries supporting this finding. |
| `related_ips` | array of strings | IP addresses involved. |
| `related_events` | array of strings | Related `signature_id`s, when applicable. |
| `first_seen` / `last_seen` | string \| null | ISO 8601 timestamps. |
| `recommendation` | string | Suggested next step for a human reviewer. |
| `false_positive_note` | string | Common benign explanations for this pattern. |

### `warnings`

Array of strings — non-fatal issues encountered during the run (e.g. a file that could not be
read, or a note that the run was cancelled).

### `unparsed_samples`

Array of strings — a limited, truncated sample of lines that could not be parsed at all.

## Compatibility policy

- **Patch and minor version bumps** (e.g. `1.0.0` → `1.1.0`) may add new fields but will not
  remove or change the meaning of existing fields.
- **Major version bumps** (e.g. `1.x.x` → `2.0.0`) may make breaking changes; consumers should
  check `schema_version` and handle unrecognized major versions explicitly rather than assume
  compatibility.
