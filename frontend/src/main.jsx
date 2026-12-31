import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { Shield, Activity, ScanSearch, BrainCircuit, History, AlertTriangle, CheckCircle2, Loader2, RefreshCw, FileDown, Globe, Cpu, ChevronRight, PackageSearch, UploadCloud } from "lucide-react";
import "./style.css";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";
const DEFAULT_MODEL = "qwen2.5-coder:3b";

function App() {
  const [target, setTarget] = useState("http://localhost:3000");
  const [authorized, setAuthorized] = useState(false);
  const [models, setModels] = useState([]);
  const [model, setModel] = useState(DEFAULT_MODEL);
  const [scan, setScan] = useState(null);
  const [history, setHistory] = useState([]);\n  const [softwareHistory, setSoftwareHistory] = useState([]);
  const [softwareFile, setSoftwareFile] = useState(null);
  const [softwareAuthorized, setSoftwareAuthorized] = useState(false);
  const [softwareResult, setSoftwareResult] = useState(null);
  const [softwareAnalysis, setSoftwareAnalysis] = useState("");
  const [analysis, setAnalysis] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [tab, setTab] = useState("overview");
  const [apiStatus, setApiStatus] = useState("checking");

  async function api(path, options = {}) {
    const res = await fetch(API + path, { headers: { "Content-Type": "application/json" }, ...options });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || data.error || "Request failed");
    return data;
  }
  async function refresh() {
    try {
      await api("/api/health");
      setApiStatus("online");
    } catch { setApiStatus("offline"); }
    try {
      const m = await api("/api/models");
      setModels(m.models || []);
      if (m.models?.length && !m.models.some(x => x.name === model)) setModel(m.models[0].name);
    } catch { setModels([]); }
    try { setHistory((await api("/api/scans")).scans || []); } catch { /* API status shown above */ }\n    try { setSoftwareHistory((await api("/api/software-scans")).scans || []); } catch { /* API status shown above */ }
  }
  useEffect(() => { refresh(); }, []);

  async function runScan() {
    setError(""); setAnalysis(""); setBusy("scan"); setTab("overview");
    try {
      const data = await api("/api/scans", { method: "POST", body: JSON.stringify({ target, authorized }) });
      setScan(data); setHistory((await api("/api/scans")).scans || []);
    } catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }

  async function runSoftwareScan() {
    if (!softwareFile || !softwareAuthorized) return;
    setError(""); setSoftwareResult(null); setSoftwareAnalysis(""); setBusy("software");
    try {
      const form = new FormData();
      form.append("file", softwareFile);
      form.append("authorized", "true");
      const res = await fetch(API + "/api/software-scans", { method: "POST", body: form });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || "Software scan failed");
      setSoftwareResult(data); setSoftwareHistory((await api("/api/software-scans")).scans || []);
    } catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }

  async function runSoftwareAnalysis() {
    if (!softwareResult) return;
    setError(""); setBusy("software-ai");
    try {
      const data = await api("/api/analyze", { method: "POST", body: JSON.stringify({ evidence: softwareResult, findings: softwareResult.findings, model }) });
      setSoftwareAnalysis(data.analysis || "");\n      if (softwareResult.id) await api(`/api/software-scans/${softwareResult.id}/analysis`, { method: "POST", body: JSON.stringify({ analysis: data.analysis || "" }) });
    } catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }
  async function downloadPdfReport(report, filename) {
    setError("");
    try {
      const response = await fetch(API + "/api/reports/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ report, filename }),
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || "PDF report generation failed");
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = filename; a.click();
      URL.revokeObjectURL(url);
    } catch (e) { setError(e.message); }
  }
  function downloadSoftwareReport() {
    if (!softwareResult) return;
    return downloadPdfReport({ ...softwareResult, ai_analysis: softwareAnalysis }, "vulnai-software-report.pdf");
  }
  async function runAnalysis() {
    if (!scan) return;
    setError(""); setBusy("ai");
    try {
      const data = await api("/api/analyze", { method: "POST", body: JSON.stringify({ evidence: scan.evidence, findings: scan.findings, model }) });
      setAnalysis(data.analysis);
      await api(`/api/scans/${scan.id}/analysis`, { method: "POST", body: JSON.stringify({ analysis: data.analysis }) });
      setHistory((await api("/api/scans")).scans || []);
    } catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }
  const counts = useMemo(() => {
    const result = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    (scan?.findings || []).forEach(f => { const k = String(f.severity || "info").toLowerCase(); if (k in result) result[k]++; });
    return result;
  }, [scan]);
  function downloadReport() {
    if (!scan) return;
    return downloadPdfReport({ ...scan, target: scan.target, ai_analysis: analysis }, "vulnai-website-report.pdf");
  }

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><b>VULNAI</b><small>SECURITY INTELLIGENCE</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <button className={tab === "overview" ? "nav active" : "nav"} onClick={() => setTab("overview")}><Activity size={17}/> Overview</button>
      <button className={tab === "history" ? "nav active" : "nav"} onClick={() => setTab("history")}><History size={17}/> Scan history</button>
      <button className={tab === "software" ? "nav active" : "nav"} onClick={() => setTab("software")}><PackageSearch size={17}/> Software scan</button>
      <div className="side-bottom">
        <div className="service-card"><div className="service-head"><span className={apiStatus === "online" ? "dot green" : "dot red"}></span> API {apiStatus}</div><small>Local inference · Ollama</small><small>{models.length} local model(s) detected</small></div>
        <div className="profile"><div className="avatar">AI</div><div><b>Local workspace</b><small>Private assessment mode</small></div></div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar"><div className="breadcrumb">Workspace <ChevronRight size={14}/> <span>{tab === "history" ? "Scan history" : tab === "software" ? "Software scan" : "Overview"}</span></div><div className="top-actions"><span className="secure-pill"><span className="dot green"></span> LOCAL-FIRST</span><button className="icon-btn" onClick={refresh} title="Refresh services"><RefreshCw size={17}/></button></div></header>
      {tab === "history" ? <section className="content"><div className="page-title"><div><div className="eyebrow">ASSESSMENT LOG</div><h1>Scan history</h1><p>Previously saved security assessments.</p></div></div><div className="panel">{(history.length + softwareHistory.length) ? <>{history.map(h => <div className="history-row" key={"web-" + h.id}><div className="history-icon"><Globe size={18}/></div><div className="history-main"><b>{h.target}</b><small>Website · {new Date(h.created_at).toLocaleString()} · {h.findings.length} finding(s)</small></div><button className="secondary small" onClick={() => { setTarget(h.target); setTab("overview"); }}>Use target</button></div>)}{softwareHistory.map(h => <div className="history-row" key={"software-" + h.id}><div className="history-icon"><PackageSearch size={18}/></div><div className="history-main"><b>{h.filename}</b><small>Software · {new Date(h.created_at).toLocaleString()} · {h.findings.length} finding(s)</small></div><button className="secondary small" onClick={() => { setSoftwareResult(h); setSoftwareAnalysis(h.ai_analysis || ""); setTab("software"); }}>View report</button></div>)}</> : <div className="empty">No saved scans yet. Run your first assessment.</div>}</div></section> : tab === "software" ? <section className="content">
        <div className="page-title"><div><div className="eyebrow">SOURCE PACKAGE REVIEW</div><h1>Software security scan</h1><p>Inspect a ZIP source-code package for common risky patterns and exposed secrets.</p></div></div>
        <div className="panel software-panel">
          <div className="panel-top"><div><div className="panel-kicker">STATIC SOURCE INSPECTION</div><h2>Upload software source</h2></div><div className="panel-icon"><PackageSearch size={20}/></div></div>
          <label className="upload-zone"><UploadCloud size={25}/><b>{softwareFile ? softwareFile.name : "Choose a ZIP archive"}</b><span>{softwareFile ? "Selected for local static inspection" : "ZIP only · maximum 20 MB · source code and manifests"}</span><input type="file" accept=".zip,application/zip" onChange={e => { setSoftwareFile(e.target.files?.[0] || null); setSoftwareResult(null); }}/></label>
          <label className="consent"><input type="checkbox" checked={softwareAuthorized} onChange={e => setSoftwareAuthorized(e.target.checked)}/> I own this software or have permission to inspect it.</label>
          <button className="primary-btn" disabled={!softwareFile || !softwareAuthorized || !!busy} onClick={runSoftwareScan}>{busy === "software" ? <><Loader2 className="spin" size={17}/> Inspecting source…</> : <><PackageSearch size={17}/> Scan software package</>}</button>
          <p className="micro-note">Files are inspected in memory. Uploaded code is never executed. Only supported text source files and dependency manifests are reviewed.</p>
        </div>
        {error && <div className="error-banner"><AlertTriangle size={18}/><span>{error}</span></div>}
        {softwareResult && <>
          <div className="section-heading"><div><div className="eyebrow">STATIC ANALYSIS RESULTS</div><h2>{softwareResult.filename}</h2></div><div className="software-actions"><button className="secondary" onClick={downloadSoftwareReport}><FileDown size={16}/> Export report</button><button className="primary-btn compact" disabled={!!busy || !models.length} onClick={runSoftwareAnalysis}>{busy === "software-ai" ? <><Loader2 className="spin" size={16}/> Analyzing…</> : <><BrainCircuit size={16}/> Explain with Ollama</>}</button></div></div>
          <div className="metrics software-metrics"><div className="metric"><small>FILES INSPECTED</small><strong>{softwareResult.file_count}</strong></div><div className="metric"><small>FINDINGS</small><strong>{softwareResult.findings.length}</strong></div><div className="metric"><small>DEPENDENCY FILES</small><strong>{softwareResult.dependency_manifests.length}</strong></div></div>
          <div className="panel results-panel software-results"><div className="results-head"><div><h3>Potential security issues</h3><small>Pattern matches require manual verification.</small></div><span className="result-count">{softwareResult.findings.length} ITEMS</span></div>
            {softwareResult.findings.length ? softwareResult.findings.map((f,i) => <div className="finding" key={i}><div className={"severity " + f.severity.toLowerCase()}>{f.severity}</div><div className="finding-content"><b>{f.title}</b><p>{f.evidence}</p><small>{f.file}{f.line ? " · line " + f.line : ""} — {f.recommendation}</small></div></div>) : <div className="empty"><CheckCircle2 size={22}/> No configured patterns matched. This does not prove the software is safe.</div>}
          </div>
          {softwareAnalysis && <div className="panel analysis-panel"><div className="analysis-meta"><BrainCircuit size={17}/> Local AI review · {model}</div><div className="markdown">{softwareAnalysis.split("\n").map((line,i) => <p key={i}>{line}</p>)}</div></div>}
          <div className="panel limitation-panel"><b>Scan limitations</b><ul>{softwareResult.limitations.map((item,i) => <li key={i}>{item}</li>)}</ul><b>Dependency manifests found</b><p>{softwareResult.dependency_manifests.length ? softwareResult.dependency_manifests.map(x => x.file).join(", ") : "None detected"}</p></div>
        </>}
        <div className="footnote"><Shield size={14}/> Static checks are advisory. This feature does not execute files, perform malware detonation, or confirm CVE status.</div>
      </section> : 
      <section className="content">
        <div className="page-title"><div><div className="eyebrow">AI-POWERED DEFENSIVE SECURITY</div><h1>Security command center</h1><p>Inspect web security posture, then let your local model explain the evidence.</p></div><div className="live-label"><span className="pulse"></span> LIVE WORKSPACE</div></div>
        <div className="hero-grid">
          <div className="panel scan-panel"><div className="panel-top"><div><div className="panel-kicker">NEW ASSESSMENT</div><h2>Target configuration</h2></div><div className="panel-icon"><ScanSearch size={20}/></div></div>
            <label>Target URL</label><div className="url-input"><Globe size={17}/><input value={target} onChange={e => setTarget(e.target.value)} placeholder="https://your-authorized-site.test"/></div>
            <div className="model-row"><div><label>LOCAL AI MODEL</label><div className="model-select"><Cpu size={16}/><select value={model} onChange={e => setModel(e.target.value)}><option value={model}>{model}</option>{models.filter(m => m.name !== model).map(m => <option key={m.name} value={m.name}>{m.name}</option>)}</select></div></div><span className="model-status">{models.length ? "OLLAMA CONNECTED" : "OLLAMA UNAVAILABLE"}</span></div>
            <label className="consent"><input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)}/> I own this target or have explicit permission to assess it.</label>
            <button className="primary-btn" disabled={!target.trim() || !authorized || !!busy} onClick={runScan}>{busy === "scan" ? <><Loader2 className="spin" size={17}/> Scanning…</> : <><ScanSearch size={17}/> Run security assessment</>}</button>
            <p className="micro-note">Lightweight HTTP, headers, cookies, DNS and TLS checks. No exploit attempts or active attacks.</p>
          </div>
          <div className="panel ai-panel"><div className="ai-glow"></div><div className="panel-top"><div><div className="panel-kicker">ON-DEVICE INTELLIGENCE</div><h2>AI security analyst</h2></div><div className="ai-icon"><BrainCircuit size={22}/></div></div><div className="ai-model-name">{model}</div><p>Scanner evidence is sent to your locally running Ollama model. Your analysis stays on your machine.</p><div className="ai-features"><span><CheckCircle2 size={14}/> Evidence-grounded</span><span><CheckCircle2 size={14}/> Local inference</span><span><CheckCircle2 size={14}/> Remediation guidance</span></div><div className="ai-footer"><span className="dot green"></span> {models.length ? "Model service detected" : "Waiting for Ollama connection"}</div></div>
        </div>
        {error && <div className="error-banner"><AlertTriangle size={18}/><span>{error}</span></div>}
        {scan && <><div className="section-heading"><div><div className="eyebrow">LATEST RESULTS</div><h2>Assessment overview</h2></div><button className="secondary" onClick={downloadReport}><FileDown size={16}/> Export report</button></div>
          <div className="metrics">{Object.entries(counts).filter(([k]) => k !== "info").map(([k,v]) => <div className="metric" key={k}><span className={"metric-dot " + k}></span><small>{k.toUpperCase()}</small><strong>{v}</strong></div>)}<div className="metric total"><small>TOTAL FINDINGS</small><strong>{scan.findings.length}</strong></div></div>
          <div className="panel results-panel"><div className="results-head"><div><h3>Detected observations</h3><small>{scan.target} · {new Date(scan.created_at).toLocaleString()}</small></div><span className="result-count">{scan.findings.length} ITEMS</span></div>
            {scan.findings.length ? scan.findings.map((f,i) => <div className="finding" key={i}><div className={"severity " + f.severity.toLowerCase()}>{f.severity}</div><div className="finding-content"><b>{f.title}</b><p>{f.evidence}</p><small>Suggested fix: {f.recommendation}</small></div><span className="source-tag">{f.source}</span></div>) : <div className="empty"><CheckCircle2 size={22}/> No findings from enabled checks. This is not proof the target is secure.</div>}
          </div>
          <div className="section-heading"><div><div className="eyebrow">LOCAL MODEL REVIEW</div><h2>AI analysis</h2></div><button className="primary-btn compact" disabled={!!busy || !models.length} onClick={runAnalysis}>{busy === "ai" ? <><Loader2 className="spin" size={16}/> Analyzing…</> : <><BrainCircuit size={16}/> Analyze with Ollama</>}</button></div>
          {analysis ? <div className="panel analysis-panel"><div className="analysis-meta"><BrainCircuit size={17}/> Generated by {model}</div><div className="markdown">{analysis.split("\n").map((line,i) => <p key={i}>{line}</p>)}</div></div> : <div className="panel analysis-placeholder"><BrainCircuit size={25}/><b>Turn scan evidence into an action plan</b><span>Run the local AI analysis to prioritize observations and generate remediation guidance.</span></div>}
        </>}
        <div className="footnote"><Shield size={14}/> VulnAI provides advisory checks only. Verify results manually and scan only authorized systems.</div>
      </section>}
    </main>
  </div>;
}

createRoot(document.getElementById("root")).render(<App />);
