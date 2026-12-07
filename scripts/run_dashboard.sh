#!/usr/bin/env bash
set -euo pipefail
if [ -x ".venv/bin/python" ]; then
  .venv/bin/python server.py
else
  python3 server.py
fi
