# Security Policy

## Scope

Hebron Log Analyzer is a local command-line tool. It performs no network requests, hosts no
service, and stores no data outside the output directory you explicitly specify. Security
reports are welcome for issues such as:

- Code execution via crafted log file content (e.g. anything resembling command/shell
  injection, unsafe deserialization, or path traversal through report output paths).
- HTML/script injection in the generated HTML report via unescaped log content.
- Denial of service triggered by a reasonably sized, malformed input file (e.g. a crash,
  not simply "large files take time to process").
- Dependency vulnerabilities affecting the shipped runtime dependencies (`typer`, `rich`,
  `python-dateutil`, `jinja2`).

## Out of scope

- Vulnerabilities requiring you to already control the machine running the tool.
- Resource usage proportional to intentionally huge or adversarial input sizes (this is a
  local analysis tool, not a hardened multi-tenant service).
- Issues in third-party log files themselves (this tool analyzes logs; it does not certify
  the systems that produced them).

## Reporting a vulnerability

Please report security issues privately rather than opening a public GitHub issue. Open a
[GitHub Security Advisory](https://github.com/Hebrondev/hebron-log-analyzer/security/advisories/new)
for this repository, or contact the maintainer directly through the profile linked from
[github.com/Hebrondev](https://github.com/Hebrondev).

Please include:

- A description of the issue and its potential impact.
- Steps to reproduce, ideally with a minimal, fully synthetic log snippet.
- The version of Hebron Log Analyzer affected (`hla version`).

## What not to include in a report

Do not include real log data, production credentials, real IP addresses tied to a specific
organization, or any other sensitive third-party data in a report, issue, or attached
reproduction file — synthesize the minimal input needed to demonstrate the problem instead.

## Local data processing

As a reminder: this tool processes log files entirely on your local machine. There is no
server-side component to this project, so vulnerability classes specific to hosted
applications (authentication bypass, multi-tenant data leakage, server-side request forgery,
etc.) do not apply.
