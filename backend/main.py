import html
import json
import os
import sqlite3
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import httpx
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether,
)

from .ai import list_local_models, ollama_chat
from .scanner import normalize_url, scan_website
from .software_scanner import MAX_ARCHIVE_BYTES, scan_software_archive

DB_PATH = Path(os.getenv("VULNAI_DB", "vulnai.db"))
app = FastAPI(title="VulnAI API", version="1.1.0", description="Local AI-assisted defensive security auditor")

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


class PdfReportRequest(BaseModel):
    report: dict
    filename: str = "vulnai-security-report.pdf"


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
    conn.execute("""CREATE TABLE IF NOT EXISTS software_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        created_at TEXT NOT NULL,
        result TEXT NOT NULL,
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
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Cannot reach Ollama: {exc}")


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
    await file.close()
    try:
        result = scan_software_archive(filename, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    created_at = datetime.now(timezone.utc).isoformat()
    conn = db()
    cur = conn.execute(
        "INSERT INTO software_scans(filename, created_at, result) VALUES (?, ?, ?)",
        (filename, created_at, json.dumps(result)),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return {"id": scan_id, "created_at": created_at, **result}


@app.get("/api/software-scans")
def software_scan_history():
    conn = db()
    rows = conn.execute(
        "SELECT id, filename, created_at, result, ai_analysis FROM software_scans ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()
    return {"scans": [
        {"id": row[0], "filename": row[1], "created_at": row[2],
         **json.loads(row[3]), "ai_analysis": row[4]}
        for row in rows
    ]}


@app.post("/api/software-scans/{scan_id}/analysis")
def save_software_analysis(scan_id: int, payload: dict):
    analysis = str(payload.get("analysis", ""))[:30000]
    conn = db()
    cur = conn.execute("UPDATE software_scans SET ai_analysis=? WHERE id=?", (analysis, scan_id))
    conn.commit()
    changed = cur.rowcount
    conn.close()
    if not changed:
        raise HTTPException(status_code=404, detail="Software scan not found.")
    return {"saved": True}


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest):
    try:
        result = ollama_chat(payload.evidence, payload.findings, model=payload.model)
        return {"analysis": result, "model": payload.model}
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Ollama request failed: {exc}")
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/reports/pdf")
def create_pdf_report(payload: PdfReportRequest):
    report = payload.report
    findings = report.get("findings", []) or []
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm,
        title="VulnAI Security Assessment",
        author="VulnAI",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, textColor=colors.HexColor("#253b72"), spaceAfter=8))
    styles.add(ParagraphStyle(name="SmallNote", parent=styles["Normal"], fontSize=8, leading=11, textColor=colors.HexColor("#586174")))
    story = [
        Paragraph("VulnAI Security Assessment", styles["ReportTitle"]),
        Paragraph("Local AI-assisted defensive security report", styles["SmallNote"]),
        Spacer(1, 8 * mm),
        Paragraph(f"<b>Target / Package:</b> {html.escape(str(report.get('target') or report.get('filename') or 'Not specified'))}", styles["BodyText"]),
        Paragraph(f"<b>Generated:</b> {html.escape(str(report.get('created_at') or datetime.now(timezone.utc).isoformat()))}", styles["BodyText"]),
        Paragraph(f"<b>Findings:</b> {len(findings)}", styles["BodyText"]),
        Spacer(1, 5 * mm),
        Paragraph("Findings", styles["Heading2"]),
    ]
    if findings:
        rows = [["Severity", "Finding", "Source / File"]]
        for finding in findings[:200]:
            rows.append([
                Paragraph(html.escape(str(finding.get("severity", "info")).upper()), styles["SmallNote"]),
                Paragraph(html.escape(str(finding.get("title", "Observation"))) + "<br/>" + html.escape(str(finding.get("recommendation", ""))[:500]), styles["SmallNote"]),
                Paragraph(html.escape(str(finding.get("source", finding.get("file", "")))[:120]), styles["SmallNote"]),
            ])
        table = Table(rows, colWidths=[23 * mm, 112 * mm, 39 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf8")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#20345f")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d3d9e5")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([table, Spacer(1, 5 * mm)])
    else:
        story.append(Paragraph("No configured checks reported findings. This does not prove the target or package is secure.", styles["BodyText"]))
    analysis = str(report.get("ai_analysis") or "").strip()
    if analysis:
        story.extend([Paragraph("Local AI explanation", styles["Heading2"]), Paragraph(html.escape(analysis).replace("\n", "<br/>")[:12000], styles["BodyText"]), Spacer(1, 4 * mm)])
    story.append(Paragraph(
        "Limitations: Results are advisory and must be manually verified. This scanner is not a guarantee of safety, full code audit, binary malware scanner, or live dependency CVE assessment.",
        styles["SmallNote"],
    ))
    doc.build(story)
    buffer.seek(0)
    safe_name = Path(payload.filename).name
    if not safe_name.lower().endswith(".pdf"):
        safe_name += ".pdf"
    return StreamingResponse(
        buffer, media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )
