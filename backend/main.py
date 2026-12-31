import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import requests
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .ai import list_local_models, ollama_chat
from .scanner import normalize_url, scan_website
from .software_scanner import MAX_ARCHIVE_BYTES, scan_software_archive

DB_PATH = Path(os.getenv("VULNAI_DB", "vulnai.db"))
app = FastAPI(title="VulnAI API", version="1.0.0", description="Local AI-assisted defensive security auditor")

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    target: str = Field(min_length=4, max_length=2048)
    authorized: bool = False


class AnalyzeRequest(BaseModel):
    evidence: dict
    findings: list[dict]
    model: str = "qwen2.5-coder:3b"


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        created_at TEXT NOT NULL,
        evidence TEXT NOT NULL,
        findings TEXT NOT NULL,
        ai_analysis TEXT DEFAULT ''
    )""")
    conn.commit()
    return conn


@app.on_event("startup")
def startup():
    conn = db()
    conn.close()


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "vulnai-api"}


@app.get("/api/models")
def models():
    try:
        return {"models": list_local_models()}
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail=f"Cannot reach Ollama: {exc}")


@app.get("/api/huggingface")
def huggingface(limit: int = 10):
    limit = max(5, min(limit, 30))
    try:
        response = requests.get(
            "https://huggingface.co/api/models",
            params={"sort": "lastModified", "direction": "-1", "limit": limit},
            timeout=15,
        )
        response.raise_for_status()
        return {"models": response.json()}
    except requests.RequestException as exc:
        raise HTTPException(status_code=502, detail=f"Hugging Face request failed: {exc}")


@app.post("/api/scans")
def create_scan(payload: ScanRequest):
    if not payload.authorized:
        raise HTTPException(status_code=400, detail="Confirm that you own or are authorized to assess this target.")
    try:
        target = normalize_url(payload.target)
        evidence, findings = scan_website(target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    created_at = datetime.now(timezone.utc).isoformat()
    conn = db()
    cur = conn.execute(
        "INSERT INTO scans(target, created_at, evidence, findings) VALUES (?, ?, ?, ?)",
        (target, created_at, json.dumps(evidence), json.dumps(findings)),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return {"id": scan_id, "target": target, "created_at": created_at, "evidence": evidence, "findings": findings}



@app.post("/api/software-scans")
async def create_software_scan(
    file: UploadFile = File(...),
    authorized: bool = Form(False),
):
    if not authorized:
        raise HTTPException(status_code=400, detail="Confirm that you own or are authorized to inspect this software.")
    filename = Path(file.filename or "upload.zip").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Upload a .zip source-code archive. Executables are not run or analyzed.")
    data = await file.read(MAX_ARCHIVE_BYTES + 1)
    try:
        result = scan_software_archive(filename, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"created_at": datetime.now(timezone.utc).isoformat(), **result}


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest):
    try:
        result = ollama_chat(payload.evidence, payload.findings, model=payload.model)
        return {"analysis": result, "model": payload.model}
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail=f"Ollama request failed: {exc}")
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.get("/api/scans")
def scan_history():
    conn = db()
    rows = conn.execute(
        "SELECT id, target, created_at, findings, ai_analysis FROM scans ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()
    return {"scans": [
        {"id": r[0], "target": r[1], "created_at": r[2],
         "findings": json.loads(r[3]), "ai_analysis": r[4]}
        for r in rows
    ]}


@app.post("/api/scans/{scan_id}/analysis")
def save_analysis(scan_id: int, payload: dict):
    analysis = str(payload.get("analysis", ""))[:30000]
    conn = db()
    cur = conn.execute("UPDATE scans SET ai_analysis=? WHERE id=?", (analysis, scan_id))
    conn.commit()
    changed = cur.rowcount
    conn.close()
    if not changed:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"saved": True}
