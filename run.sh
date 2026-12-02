#!/usr/bin/env bash
set -e

if [ ! -x .venv/bin/python ]; then
    echo "[Phantom] creating virtual environment..."
    python3 -m venv .venv
fi

echo "[Phantom] installing dependencies..."
.venv/bin/python -m pip install --upgrade pip >/dev/null
.venv/bin/python -m pip install -r requirements.txt

echo "[Phantom] starting server on http://127.0.0.1:8000  (admin / phantom)"
echo "[Phantom] collect real data in another terminal:  .venv/bin/python -m agent --follow"
.venv/bin/python -m uvicorn app.main:app --port 8000
