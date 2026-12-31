# VulnAI — Full-stack local AI security auditor

A hackathon-ready full-stack version of the Streamlit prototype.

## Stack
- Frontend: React + Vite
- Backend: FastAPI
- Persistence: SQLite
- Local inference: Ollama (default model: `qwen2.5-coder:3b`)
- Discovery: Hugging Face Hub API
- Optional scanner integration: add OWASP ZAP in a later iteration

## Run with Docker Desktop (Windows)

1. Make sure Ollama is running on Windows and the model exists:
   ```powershell
   ollama list
   ollama run qwen2.5-coder:3b
   ```
   You can exit the interactive model after confirming it responds.

2. From the repository root:
   ```powershell
   docker compose up --build
   ```

3. Open:
   - Frontend: http://localhost:5173
   - API docs: http://localhost:8000/docs
   - Health: http://localhost:8000/api/health

Docker reaches host Ollama through `host.docker.internal:11434`. If running the API directly on Windows instead of Docker, set `OLLAMA_BASE_URL=http://127.0.0.1:11434`.

## Run without Docker

Terminal 1 (repository root):
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
$env:OLLAMA_BASE_URL="http://127.0.0.1:11434"
$env:OLLAMA_MODEL="qwen2.5-coder:3b"
uvicorn backend.main:app --reload --port 8000
```

Terminal 2:
```powershell
cd frontend
npm install
npm run dev
```

## Features
- Responsive security dashboard
- HTTP response header and cookie observations
- DNS and TLS certificate checks
- Ollama model discovery and evidence-grounded AI analysis
- Scan history persisted in SQLite
- JSON report export
- Hugging Face model discovery (metadata only; no automatic model execution)


## Software source-package scanning

The dashboard's **Software scan** tab accepts ZIP archives containing supported source-code files and dependency manifests. It performs bounded, in-memory static pattern checks for common risky code patterns and possible embedded credentials, then can send the findings to the configured local Ollama model for an explanation.

The scanner never extracts or executes uploaded code. It has limits of 20 MB compressed input, 500 archive entries, 1 MB per inspected file, and 10 MB total uncompressed source inspected. It is not a binary malware scanner, sandbox, full code auditor, or live dependency CVE checker. Findings are heuristic and require manual verification; a clean scan is not proof of safety.

## Important safety notes
This is a local development/hackathon tool, not a production multi-tenant scanner. Run it only on targets you own or are explicitly authorized to assess. The authorization checkbox is a workflow reminder, not a technical authorization mechanism. Do not expose the API publicly: before deployment, implement authenticated users, strict target allowlists, DNS/IP validation against SSRF, rate limits, job isolation, and audit logging. The current scanner performs non-invasive HTTP/DNS/TLS checks only; it does not exploit vulnerabilities or run an active ZAP scan.
