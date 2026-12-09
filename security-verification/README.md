# Security verification

Policy gate and vulnerability-intelligence workflow for an engagement the operator is authorized to assess.

Phase 1 answers whether a target, action, account, and time are inside an approved scope, and writes an append-only audit row. Later phases keep CVE correlation, OpenAPI route extraction, validation records, impact summaries, and reports behind that same gate. External scanners are named and classified, and this service does not start them.

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```
