# VulnAI — Local AI Security Auditor

A hackathon MVP for **authorized** website security assessment. VulnAI combines lightweight website intelligence checks, optional OWASP ZAP baseline results, Hugging Face model discovery, and a locally hosted Ollama model that explains evidence.

## What is included

- Streamlit dashboard
- HTTP response/security-header and cookie checks
- TLS certificate expiry/hostname checks
- DNS/IP lookup
- Hugging Face Hub model discovery (metadata only; no automatic execution/download)
- Ollama local model integration for evidence-grounded explanations
- JSON report export
- Optional OWASP ZAP baseline integration through the ZAP API

## Safety

Only assess websites you own or have explicit permission to test. The app performs lightweight HTTP/TLS/DNS checks against the URL you enter. ZAP integration is opt-in and should be pointed only at an approved target. Do not expose this app publicly without authentication, scope controls, rate limiting, and SSRF protections. AI output is advisory, not proof of exploitability.

## Quick start

Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
ollama pull qwen2.5:3b
streamlit run app.py
```

If you already have a local Ollama model, set its exact tag in the sidebar.

## Optional OWASP ZAP

Run ZAP locally (for example with Docker) and enable the ZAP section in the app. Configure the ZAP API URL and API key to match your local instance. The baseline scan is passive-oriented; still use it only on authorized targets.

## Hugging Face discovery

The Model Hub tab queries the public Hugging Face Hub API for recently updated models. It displays metadata and links only. Review model cards, licenses, file formats, and trust requirements before downloading anything. New models are never automatically executed.

## Project structure

- `app.py` — Streamlit UI and assessment orchestration
- `requirements.txt` — Python dependencies
- `.env.example` — optional local configuration

## Limitations

This is a demo, not a full penetration-testing product. It does not establish that a site is secure, and it does not attempt exploitation. Findings are heuristic and should be manually verified.
