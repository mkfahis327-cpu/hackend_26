# VulnAI — Full-stack Local AI Security Auditor

VulnAI is a hackathon project for **authorized, defensive** website security assessment. The current full-stack app uses React + Vite, FastAPI, SQLite, and a local Ollama model. The original Streamlit MVP remains available as `app.py`.

## Full-stack architecture

- **Frontend:** React + Vite responsive security dashboard
- **Backend:** FastAPI REST API (`/api/docs`)
- **Storage:** SQLite scan history
- **Local AI:** Ollama; default model `qwen2.5-coder:3b`
- **Website checks:** HTTP response headers, cookie flags, DNS and TLS certificate metadata
- **Software checks:** upload a ZIP source package for static checks for exposed credentials, risky dynamic execution, disabled TLS verification, unsafe deserialization, and dependency manifest discovery (no code execution)
- **Model discovery:** Hugging Face Hub metadata (discovery only; no automatic model downloads or execution)
- **Reports:** JSON export for website and software assessments


## Scan a software source package

Open **Software scan** in the dashboard and upload a ZIP containing source code and/or dependency manifests. Confirm that you own the software or have permission to inspect it, then start the scan.

- ZIP upload limit: 20 MB
- Maximum inspected files: 500
- Maximum individual text file: 1 MB
- Maximum total uncompressed text inspected: 10 MB
- Supported text formats include Python, JavaScript/TypeScript, Java, Go, Rust, PHP, Ruby, C#, shell scripts, JSON/YAML/TOML, and common dependency manifests.
- The scanner reads files in memory and never executes uploaded code.
- Findings are heuristic pattern matches and may include false positives or miss issues.

The software scan currently does **not** perform binary malware analysis, sandbox execution, full semantic code analysis, or live CVE matching for dependencies. Dependency manifests are identified for follow-up review; they are not declared vulnerable or safe by this scanner.

## Run the full-stack app (Windows + Docker Desktop)

1. Confirm Ollama is running and the exact model tag is installed:
   ```powershell
   ollama list
   ollama run qwen2.5-coder:3b
   ```
   Confirm it responds, then exit the interactive session.

2. From the repository root:
   ```powershell
   docker compose up --build
   ```

3. Open:
   - Dashboard: http://localhost:5173
   - Backend API docs: http://localhost:8000/docs
   - API health: http://localhost:8000/api/health

The Docker API container uses `host.docker.internal:11434` to reach Ollama on Windows. If the API cannot connect to Ollama, configure Ollama to listen on an address reachable from Docker (for example, set `OLLAMA_HOST=0.0.0.0:11434` for the Ollama service), restart Ollama, and keep the port restricted to your trusted local machine/network. Do not expose Ollama to the public internet.

## Run without Docker

Terminal 1, from the repository root:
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

## Original Streamlit prototype

The original prototype is still in `app.py`:
```powershell
pip install -r requirements.txt
$env:OLLAMA_MODEL="qwen2.5-coder:3b"
streamlit run app.py
```

## Safety and limitations

Only assess systems you own or have explicit permission to assess. The scanner currently performs non-invasive HTTP/DNS/TLS checks; it does not exploit vulnerabilities or run active ZAP scans. AI output is advisory and must be manually verified.

This is a local hackathon/development build, **not production-ready for public deployment**. The authorization checkbox is a reminder, not an authorization control. Before exposing the API beyond localhost, add authentication, strict target allowlists, DNS/IP validation to prevent SSRF, rate limiting, isolated scan jobs, and audit logging. Never expose the API or Ollama directly to the public internet.

See [FULLSTACK_README.md](FULLSTACK_README.md) for expanded setup notes.
