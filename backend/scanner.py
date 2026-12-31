import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

HEADER_CHECKS = [
    ("Strict-Transport-Security", "strict-transport-security", "Missing HSTS header", "medium",
     "For HTTPS sites, configure an appropriate Strict-Transport-Security policy."),
    ("Content-Security-Policy", "content-security-policy", "Missing Content-Security-Policy header", "medium",
     "Define a restrictive Content-Security-Policy and tune it to required resources."),
    ("X-Content-Type-Options", "x-content-type-options", "Missing X-Content-Type-Options header", "low",
     "Set X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "referrer-policy", "Missing Referrer-Policy header", "low",
     "Set a privacy-conscious Referrer-Policy."),
    ("Permissions-Policy", "permissions-policy", "Missing Permissions-Policy header", "low",
     "Restrict browser features the application does not need."),
]


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Enter a target URL.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP and HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    if parsed.port and not (1 <= parsed.port <= 65535):
        raise ValueError("Invalid port.")
    return parsed.geturl()


def scan_website(raw_url: str):
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    host = parsed.hostname
    findings = []
    evidence = {
        "url": url,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "http": {},
        "dns": {},
        "tls": {},
    }

    try:
        response = requests.get(
            url, timeout=12, allow_redirects=True, stream=True,
            headers={"User-Agent": "VulnAI-Local-Auditor/1.0"},
        )
        headers = {k.lower(): v for k, v in response.headers.items()}
        evidence["http"] = {
            "status_code": response.status_code,
            "final_url": response.url,
            "headers": dict(response.headers),
            "server": response.headers.get("Server"),
        }
        for label, key, title, severity, recommendation in HEADER_CHECKS:
            if key not in headers and (key != "strict-transport-security" or parsed.scheme == "https"):
                findings.append({
                    "source": "HTTP", "title": title, "severity": severity,
                    "evidence": f"{label} response header was not present.",
                    "recommendation": recommendation, "confidence": "high",
                })
        cookie = headers.get("set-cookie", "").lower()
        missing = []
        if cookie:
            if parsed.scheme == "https" and "secure" not in cookie:
                missing.append("Secure")
            if "httponly" not in cookie:
                missing.append("HttpOnly")
            if "samesite" not in cookie:
                missing.append("SameSite")
        if missing:
            findings.append({
                "source": "HTTP", "title": "Cookie may be missing security attributes",
                "severity": "medium", "evidence": "Set-Cookie appears to omit: " + ", ".join(missing),
                "recommendation": "Set Secure on HTTPS cookies, HttpOnly for session cookies, and an appropriate SameSite policy.",
                "confidence": "medium",
            })
        response.close()
    except requests.RequestException as exc:
        evidence["http_error"] = str(exc)
        findings.append({
            "source": "HTTP", "title": "HTTP request failed", "severity": "info",
            "evidence": str(exc), "recommendation": "Check reachability and approved scan scope.",
            "confidence": "high",
        })

    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
        evidence["dns"] = {"hostname": host, "addresses": addresses}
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
            evidence["tls"] = {
                "subject": cert.get("subject"), "issuer": cert.get("issuer"),
                "expires": expiry.isoformat(), "days_remaining": days,
            }
            if days < 0 or days < 21:
                findings.append({
                    "source": "TLS", "title": "TLS certificate expired" if days < 0 else "TLS certificate expires soon",
                    "severity": "high" if days < 0 else "medium",
                    "evidence": f"Certificate {'expired ' + str(abs(days)) + ' days ago' if days < 0 else 'expires in ' + str(days) + ' days'}.",
                    "recommendation": "Renew and deploy a valid certificate.", "confidence": "high",
                })
        except Exception as exc:
            evidence["tls"] = {"error": str(exc)}
    return evidence, findings
