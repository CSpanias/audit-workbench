# Installation

Python 3.11 or later is required. From the repository directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Run `audit-workbench --version` to confirm the installation. For development
and tests, install `python -m pip install -e ".[dev]"`.

To build the documentation locally:

```powershell
python -m pip install -e ".[docs]"
python -m mkdocs serve
```
