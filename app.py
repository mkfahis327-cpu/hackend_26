import json
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import pandas as pd
import requests
import streamlit as st

st.set_page_config(page_title="VulnAI | Local Security Auditor", page_icon="🛡️", layout="wide")

DEFAULT_OLLAMA = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
DEFAULT_ZAP = os.getenv("ZAP_API_URL", "http://localhost:8080")
DEFAULT_ZAP_KEY = os.getenv("ZAP_API_KEY", "")

st.title("🛡️ VulnAI")
st.caption("Local AI-assisted website security assessment · Authorized targets only")

with st.sidebar:
    st.header("Local services")
    ollama_url = st.text_input("Ollama URL", DEFAULT_OLLAMA)
    ollama_model = st.text_input("Ollama model tag", DEFAULT_MODEL)
    st.divider()
    st.subheader("Optional OWASP ZAP")
    use_zap = st.checkbox("Enable ZAP baseline scan")
    zap_url = st.text_input("ZAP API URL", DEFAULT_ZAP, disabled=not use_zap)
    zap_key = st.text_input("ZAP API key", DEFAULT_ZAP_KEY, type="password", disabled=not use_zap)
    st.caption("Only scan systems you own or are authorized to assess.")

def normalize_url(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("Enter a URL.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use a valid http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    return parsed

def assess_website(raw_url):
    parsed = normalize_url(raw_url)
    url = parsed.geturl()
    findings = []
    evidence = {"url": url, "checked_at": datetime.now(timezone.utc).isoformat(), "http": {}, "tls": {}, "dns": {}}
    try:
        response = requests.get(url, timeout=12, allow_redirects=True, headers={"User-Agent": "VulnAI-Hackathon/0.1"}, stream=True)
        evidence["http"] = {
            "status_code": response.status_code,
            "final_url": response.url,
            "server": response.headers.get("Server"),
            "headers": dict(response.headers),
            "set_cookie": response.headers.get("Set-Cookie", ""),
        }
        headers = {k.lower(): v for k, v in response.headers.items()}
        checks = [
            ("Strict-Transport-Security", "strict-transport-security", "Missing HSTS header", "medium", "For HTTPS sites, configure an appropriate Strict-Transport-Security policy after confirming HTTPS is enforced."),
            ("Content-Security-Policy", "content-security-policy", "Missing Content-Security-Policy header", "medium", "Define a restrictive Content-Security-Policy and tune it to the application's required resources."),
            ("X-Content-Type-Options", "x-content-type-options", "Missing X-Content-Type-Options header", "low", "Set X-Content-Type-Options: nosniff."),
            ("Referrer-Policy", "referrer-policy", "Missing Referrer-Policy header", "low", "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin."),
            ("Permissions-Policy", "permissions-policy", "Missing Permissions-Policy header", "low", "Restrict browser features that the application does not need."),
        ]
        for label, key, title, severity, fix in checks:
            if key not in headers and (key != "strict-transport-security" or parsed.scheme == "https"):
                findings.append({"source": "HTTP", "title": title, "severity": severity, "evidence": f"{label} response header was not present.", "recommendation": fix, "confidence": "high"})
        cookie = headers.get("set-cookie", "")
        if cookie:
            cookie_flags = []
            if parsed.scheme == "https" and "secure" not in cookie.lower():
                cookie_flags.append("Secure")
            if "httponly" not in cookie.lower():
                cookie_flags.append("HttpOnly")
            if "samesite" not in cookie.lower():
                cookie_flags.append("SameSite")
            if cookie_flags:
                findings.append({"source": "HTTP", "title": "Cookie missing security attributes", "severity": "medium", "evidence": "Set-Cookie response appears to omit: " + ", ".join(cookie_flags), "recommendation": "Set Secure on HTTPS cookies, HttpOnly for session cookies, and an appropriate SameSite policy.", "confidence": "medium"})
        response.close()
    except requests.RequestException as exc:
        evidence["http_error"] = str(exc)
        findings.append({"source": "HTTP", "title": "HTTP request failed", "severity": "info", "evidence": str(exc), "recommendation": "Check reachability, DNS, TLS and whether the target is in the approved scope.", "confidence": "high"})
    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos})
        evidence["dns"] = {"hostname": host, "addresses": ips}
    except socket.gaierror as exc:
        evidence["dns"] = {"hostname": host, "error": str(exc)}
    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, parsed.port or 443), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            evidence["tls"] = {"subject": cert.get("subject"), "issuer": cert.get("issuer"), "expires": expiry.isoformat(), "days_remaining": days}
            if days < 0:
                findings.append({"source": "TLS", "title": "TLS certificate expired", "severity": "high", "evidence": f"Certificate expired {abs(days)} days ago.", "recommendation": "Renew and deploy a valid certificate.", "confidence": "high"})
            elif days < 21:
                findings.append({"source": "TLS", "title": "TLS certificate expires soon", "severity": "medium", "evidence": f"Certificate expires in {days} days.", "recommendation": "Renew the certificate before expiration.", "confidence": "high"})
        except Exception as exc:
            evidence["tls"] = {"error": str(exc)}
            findings.append({"source": "TLS", "title": "TLS inspection failed", "severity": "info", "evidence": str(exc), "recommendation": "Manually verify the certificate chain and hostname.", "confidence": "low"})
    return evidence, findings

def discover_models(limit=12):
    response = requests.get("https://huggingface.co/api/models", params={"sort": "lastModified", "direction": "-1", "limit": limit, "full": "true"}, timeout=15)
    response.raise_for_status()
    return response.json()

def ask_ollama(base_url, model, evidence, findings):
    prompt = (
        "You are a cautious defensive security analyst. Analyze ONLY the supplied observations. "
        "Do not invent vulnerabilities or claim exploitability without evidence. Distinguish confirmed "
        "configuration observations from potential security impact. Return concise Markdown with: "
        "Executive summary, prioritized findings, confidence/limitations, and remediation. "
        "Do not provide exploit payloads or instructions.\n\n"
        + json.dumps({"evidence": evidence, "findings": findings}, indent=2)[:18000]
    )
    response = requests.post(
        base_url.rstrip("/") + "/api/chat",
        json={"model": model, "stream": False, "messages": [{"role": "user", "content": prompt}]},
        timeout=120,
    )
    response.raise_for_status()
    return response.json().get("message", {}).get("content", "No response from model.")

def run_zap_baseline(base_url, api_key, target):
    params = {"url": target, "maxChildren": "10"}
    if api_key:
        params["apikey"] = api_key
    response = requests.get(base_url.rstrip("/") + "/JSON/spider/action/scan/", params=params, timeout=15)
    response.raise_for_status()
    scan_id = response.json().get("scan")
    if scan_id is None:
        raise RuntimeError("ZAP did not return a spider scan ID.")
    # Poll the spider and then request passive-scan results; no active scan is started.
    import time
    for _ in range(30):
        status = requests.get(base_url.rstrip("/") + "/JSON/spider/view/status/", params={"scanId": scan_id, "apikey": api_key}, timeout=10).json().get("status", "0")
        if status == "100":
            break
        time.sleep(1)
    alerts = requests.get(base_url.rstrip("/") + "/JSON/alert/view/alerts/", params={"baseurl": target, "apikey": api_key}, timeout=15)
    alerts.raise_for_status()
    return alerts.json().get("alerts", [])

tab_scan, tab_models, tab_report = st.tabs(["🔎 Website assessment", "🤗 Model Hub", "📄 Report"])

with tab_scan:
    st.subheader("Assess an authorized website")
    target = st.text_input("Website URL", placeholder="https://your-authorized-test-site.example")
    st.info("This MVP performs lightweight HTTP, header, cookie, DNS and TLS checks. Run it only against a system you own or have permission to assess.")
    if st.button("Run assessment", type="primary", disabled=not target):
        try:
            with st.spinner("Collecting website evidence..."):
                evidence, findings = assess_website(target)
            if use_zap:
                with st.spinner("Running optional ZAP spider + passive alert retrieval..."):
                    zap_alerts = run_zap_baseline(zap_url, zap_key, normalize_url(target).geturl())
                    for alert in zap_alerts:
                        findings.append({
                            "source": "OWASP ZAP",
                            "title": alert.get("name", "ZAP alert"),
                            "severity": str(alert.get("risk", "Informational")).lower(),
                            "evidence": alert.get("description", "")[:1200],
                            "recommendation": alert.get("solution", "Review the ZAP alert and verify it manually."),
                            "confidence": "scanner-reported; verify manually",
                        })
            st.session_state["evidence"] = evidence
            st.session_state["findings"] = findings
            st.session_state["target"] = target
        except Exception as exc:
            st.error(f"Assessment failed: {exc}")
    if "findings" in st.session_state:
        findings = st.session_state["findings"]
        counts = {level: sum(1 for f in findings if f["severity"].lower() == level) for level in ["critical", "high", "medium", "low"]}
        cols = st.columns(4)
        for col, level in zip(cols, ["critical", "high", "medium", "low"]):
            col.metric(level.title(), counts[level])
        st.write(f"**Target:** {st.session_state['target']}")
        st.write(f"**Findings:** {len(findings)}")
        if findings:
            st.dataframe(pd.DataFrame(findings), use_container_width=True, hide_index=True)
        else:
            st.success("No findings from the enabled lightweight checks. This does not mean the website is secure.")
        if st.button("Ask local AI to analyze findings"):
            try:
                with st.spinner("Waiting for local Ollama model..."):
                    analysis = ask_ollama(ollama_url, ollama_model, st.session_state["evidence"], findings)
                st.session_state["analysis"] = analysis
            except Exception as exc:
                st.error(f"Ollama request failed: {exc}. Check that Ollama is running and the model tag is installed.")
        if st.session_state.get("analysis"):
            st.markdown("### Local AI analysis")
            st.markdown(st.session_state["analysis"])

with tab_models:
    st.subheader("Discover recently updated Hugging Face models")
    st.caption("Discovery only: this page does not download or execute models. Review each model card and license before use.")
    limit = st.slider("Number of models", 5, 30, 12)
    if st.button("Discover models"):
        try:
            with st.spinner("Querying Hugging Face Hub..."):
                models = discover_models(limit)
            rows = []
            for item in models:
                rows.append({
                    "Model": item.get("modelId") or item.get("id"),
                    "Downloads": item.get("downloads", 0),
                    "Likes": item.get("likes", 0),
                    "Last modified": item.get("lastModified", ""),
                    "Pipeline": item.get("pipeline_tag", ""),
                    "Library": item.get("library_name", ""),
                    "URL": "https://huggingface.co/" + (item.get("modelId") or item.get("id", "")),
                })
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        except Exception as exc:
            st.error(f"Hugging Face discovery failed: {exc}")

with tab_report:
    st.subheader("Export assessment")
    if "evidence" not in st.session_state:
        st.info("Run an assessment first.")
    else:
        report = {
            "project": "VulnAI",
            "target": st.session_state.get("target"),
            "evidence": st.session_state["evidence"],
            "findings": st.session_state.get("findings", []),
            "ai_analysis": st.session_state.get("analysis", ""),
            "disclaimer": "Advisory assessment only. Findings require manual verification.",
        }
        st.download_button("Download JSON report", json.dumps(report, indent=2, default=str), file_name="vulnai-report.json", mime="application/json")
        st.json({"target": report["target"], "finding_count": len(report["findings"]), "ai_analysis_available": bool(report["ai_analysis"])})
