$ErrorActionPreference = "Stop"
if (Test-Path ".venv\Scripts\python.exe") {
    .venv\Scripts\python.exe server.py
} else {
    python server.py
}
