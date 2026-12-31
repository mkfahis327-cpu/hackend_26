# VulnAI — Local development guide

VulnAI runs directly on your computer. The project uses React 19 + Vite, Lucide React, Python + FastAPI, SQLite, HTTPX, Pydantic, Ollama, ReportLab and Pytest.

## Local prerequisites
- Python 3.10+
- Node.js 20+
- Ollama installed and running locally

## Start Ollama

    ollama pull qwen2.5-coder:3b
    ollama serve

If Ollama is already running as a service, leave it running.

## Start FastAPI (repository root)

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    py -m pip install --upgrade pip
    pip install -r backend/requirements.txt
    Copy-Item .env.example .env
    py -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000

API docs: http://127.0.0.1:8000/docs

## Start React + Vite (second terminal)

    cd frontend
    npm install
    npm run dev

Open http://localhost:5173.

## Run tests
From the repository root with the virtual environment activated:

    pytest -q

## Technology responsibilities
- React 19 + Vite: frontend dashboard
- Lucide React: icons
- FastAPI + Pydantic: API and request validation
- SQLite: website and software scan history
- HTTPX: outbound website requests and Ollama API calls
- Ollama: local explanations and remediation suggestions
- ReportLab: PDF report generation
- Pytest: backend tests

## Software package scan

Upload a ZIP of source code in the Software scan tab. The scanner uses bounded in-memory inspection and never executes uploaded code. It looks for common risky patterns and inventories dependency manifests. It is not a binary malware scanner, full code auditor or live dependency CVE checker. Findings require manual verification.

## Safety

Use only against websites and software you own or have permission to assess. Keep FastAPI and Ollama bound to localhost for local development. The authorization checkbox is a reminder, not a substitute for technical access controls.
