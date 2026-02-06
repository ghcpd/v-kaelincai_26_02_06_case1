# issue_project_fixed

This repository contains a fixed version of a network ping utility that previously contained a command injection vulnerability. The fix implements strict input validation and runs ping commands without invoking a shell.

Quick start

1. Create a virtual environment and install deps:

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
```

2. Run tests:

```bash
pytest tests/ -v
```

3. Run API:

```bash
python -m issue_project_fixed.src.app
```

API

GET /api/ping?host=<host>&count=<n>

Returns JSON with `output` and `returncode`. Hosts containing shell metacharacters are rejected with HTTP 400.
