# Supported Formats

Hebron Log Analyzer detects a log file's format automatically by scoring a sample of its
leading lines against every registered parser, and falls back to a generic text parser when
no format scores above the detection threshold. A format can also be forced explicitly with
`--format {auto,json,syslog,web,generic}`.

## JSON Lines (`json`)

One JSON object per line (`.jsonl` or `.json` files formatted this way).

**Example:**

```json
{"timestamp": "2024-01-01T12:00:00Z", "level": "error", "message": "Payment gateway timeout", "service": "payments"}
```

**Recognized field names** (first match wins):

| Concept   | Candidate keys |
|-----------|----------------|
| Timestamp | `timestamp`, `time`, `datetime`, `date`, `@timestamp` |
| Severity  | `level`, `severity`, `log_level`, `priority` |
| Message   | `message`, `msg`, `event`, `description` |
| Source    | `source`, `service`, `logger`, `component`, `application`, `app` |

**Limitations:** each line must be a complete, independent JSON object. A single JSON document
pretty-printed across multiple lines is not supported in this version, since files are read
line by line.

## Syslog (`syslog`)

Classic BSD syslog (RFC 3164), with or without a leading `<PRI>` value.

**Example:**

```
<34>Jan 12 06:25:43 myhost sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 4444 ssh2
```

- When `<PRI>` is present, severity is decoded from `PRI mod 8` per RFC 5424 severity levels.
- Without `<PRI>`, severity is `UNKNOWN` (syslog lines rarely carry an explicit level in the
  message text itself).
- `hostname`/`tag` is mapped to `source`; the message following the last `:` becomes the
  entry's message.

**Limitations:** classic syslog timestamps have no year; a naive year is assumed to be the
current year at parse time.

## Web access logs (`web`)

Apache/Nginx access logs in the "combined" log format.

**Example:**

```
127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326 "-" "curl/7.68.0"
```

- `http_method`, `http_path`, and `http_status` are extracted directly.
- Severity is derived from the status class: `5xx → ERROR`, `4xx → WARNING`, everything
  else → `INFO`. This is a display convenience, not a field present in the original log line.

**Limitations:** only the "combined" format is recognized; the shorter "common" log format
(without referrer/user-agent) is still parsed correctly since those trailing fields are
optional in the parser's pattern.

## Generic text (`generic`)

The fallback parser used when no other format is confidently detected, and the parser always
used for genuinely unstructured application logs.

It attempts to extract, on a best-effort basis:

- A timestamp (ISO 8601, Apache-style, classic syslog-style, or `MM/DD/YYYY HH:MM:SS`).
- A severity keyword (`INFO`, `WARN`/`WARNING`, `ERROR`, `DEBUG`, `CRITICAL`, ...).
- A bracketed source tag, e.g. `[OrderService]`.
- An HTTP method/path/status if the line happens to contain one (e.g. embedded access-log-like
  text inside an application log).
- IP addresses anywhere in the line.

The full original line is always kept as the entry's message; nothing is ever guessed or
fabricated beyond what is directly extractable.

## How the fallback works

1. Up to the first 25 non-empty lines of a file are scored against each specific parser
   (`json`, `web`, `syslog`) using a simple match ratio.
2. If the best score is at or above the detection threshold (0.6), that parser is used for the
   entire file.
3. Otherwise, the generic text parser is used for the entire file.
4. A line that a parser genuinely cannot interpret at all (empty/whitespace-only under the
   generic parser, or malformed JSON under the JSON parser) is counted as *unparsed* rather
   than dropped, and a truncated sample is kept for the report.

A file that mixes multiple formats (e.g. JSON lines interleaved with plain text) will likely
fall back to the generic parser for its entire contents, since the score for any single
specific parser will stay below the detection threshold. This is intentional: switching
parsers mid-file would make the resulting statistics harder to reason about.
