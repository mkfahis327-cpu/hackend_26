import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { Shield, Activity, ScanSearch, BrainCircuit, History, Settings2, ExternalLink, AlertTriangle, CheckCircle2, Loader2, RefreshCw, FileDown, Globe, Cpu, ChevronRight } from "lucide-react";
import "./style.css";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";
const DEFAULT_MODEL = "qwen2.5-coder:3b";

function App() {
  const [target, setTarget] = useState("http://localhost:3000");
  const [authorized, setAuthorized] = useState(false);
  const [models, setModels] = useState([]);
  const [model, setModel] = useState(DEFAULT_MODEL);
  const [scan, setScan] = useState(null);
  const [history, setHistory] = useState([]);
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
    try { setHistory((await api("/api/scans")).scans || []); } catch { /* API status shown above */ }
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
    const blob = new Blob([JSON.stringify({ project: "VulnAI", ...scan, ai_analysis: analysis, disclaimer: "Advisory only. Manually verify findings." }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob); const a = document.createElement("a");
    a.href = url; a.download = "vulnai-report.json"; a.click(); URL.revokeObjectURL(url);
  }

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><b>VULNAI</b><small>SECURITY INTELLIGENCE</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <button className={tab === "overview" ? "nav active" : "nav"} onClick={() => setTab("overview")}><Activity size={17}/> Overview</button>
      <button className={tab === "history" ? "nav active" : "nav"} onClick={() => setTab("history")}><History size={17}/> Scan history</button>
      <div className="side-bottom">
        <div className="service-card"><div className="service-head"><span className={apiStatus === "online" ? "dot green" : "dot red"}></span> API {apiStatus}</div><small>Local inference · Ollama</small><small>{models.length} local model(s) detected</small></div>
        <div className="profile"><div className="avatar">AI</div><div><b>Local workspace</b><small>Private assessment mode</small></div></div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar"><div className="breadcrumb">Workspace <ChevronRight size={14}/> <span>{tab === "history" ? "Scan history" : "Overview"}</span></div><div className="top-actions"><span className="secure-pill"><span className="dot green"></span> LOCAL-FIRST</span><button className="icon-btn" onClick={refresh} title="Refresh services"><RefreshCw size={17}/></button></div></header>
      {tab === "history" ? <section className="content"><div className="page-title"><div><div className="eyebrow">ASSESSMENT LOG</div><h1>Scan history</h1><p>Previously saved security assessments.</p></div></div><div className="panel">{history.length ? history.map(h => <div className="history-row" key={h.id}><div className="history-icon"><Globe size={18}/></div><div className="history-main"><b>{h.target}</b><small>{new Date(h.created_at).toLocaleString()} · {h.findings.length} finding(s)</small></div><button className="secondary small" onClick={() => { setTarget(h.target); setTab("overview"); }}>Use target</button></div>) : <div className="empty">No saved scans yet. Run your first assessment.</div>}</div></section> :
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
