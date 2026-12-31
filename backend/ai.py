import os
import requests


def ollama_chat(evidence, findings, model=None, base_url=None):
    model = model or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
    base_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")).rstrip("/")
    prompt = (
        "Act as a cautious defensive application-security analyst. Analyze only the supplied scanner evidence. "
        "Do not invent vulnerabilities. Separate observed configuration issues from inferred risks. "
        "Return concise Markdown with: Executive summary, prioritized findings, confidence and limitations, "
        "and actionable remediation. Do not provide exploit payloads or attack instructions.\n\n"
        f"EVIDENCE: {evidence}\nFINDINGS: {findings}"
    )
    response = requests.post(
        f"{base_url}/api/chat",
        json={"model": model, "stream": False, "messages": [{"role": "user", "content": prompt}]},
        timeout=180,
    )
    if response.status_code == 404:
        try:
            detail = response.json().get("error", response.text)
        except ValueError:
            detail = response.text
        raise RuntimeError(f"Ollama returned 404. Check model tag '{model}' and API endpoint. Details: {detail}")
    response.raise_for_status()
    return response.json().get("message", {}).get("content", "The model returned an empty response.")


def list_local_models(base_url=None):
    base_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")).rstrip("/")
    response = requests.get(f"{base_url}/api/tags", timeout=10)
    response.raise_for_status()
    return response.json().get("models", [])
