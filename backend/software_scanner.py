"""Safe, static inspection of uploaded source-code ZIP archives.

This module never extracts files to disk or executes uploaded code.
It is a heuristic review, not malware detection or a CVE database.
"""
from __future__ import annotations

import io
import re
import zipfile
from pathlib import PurePosixPath

MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_FILES = 500
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".env", ".sh", ".ps1", ".bat", ".php",
    ".java", ".go", ".rs", ".rb", ".cs", ".xml", ".properties",
    ".txt", ".gradle", ".sql",
}

RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high",
     "Private key material appears in source", "Remove the private key, rotate it immediately, and load secrets from a secure secret manager."),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high",
     "Possible AWS access key embedded in source", "Revoke or rotate the exposed key and use a scoped runtime identity."),
    ("hardcoded-secret", re.compile(r"(?i)\b(api[_-]?key|secret|password|access[_-]?token)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"), "medium",
     "Possible hard-coded credential", "Move credentials to environment variables or a secret manager; rotate any real exposed credential."),
    ("dynamic-eval", re.compile(r"\b(?:eval|exec)\s*\("), "medium",
     "Dynamic code execution call detected", "Avoid evaluating untrusted input; use explicit parsers and allowlisted operations."),
    ("shell-true", re.compile(r"\bshell\s*=\s*True\b"), "medium",
     "Subprocess call may invoke a shell", "Prefer argument arrays with shell=False and validate all externally supplied arguments."),
    ("tls-verification-disabled", re.compile(r"(?i)\bverify\s*=\s*False\b"), "high",
     "TLS certificate verification appears disabled", "Enable certificate verification and configure a trusted CA bundle."),
    ("unsafe-pickle", re.compile(r"\bpickle\.(?:loads|load)\s*\("), "high",
     "Python pickle deserialization detected", "Never deserialize pickle data from untrusted sources; use a safe, schema-validated format."),
    ("unsafe-yaml", re.compile(r"\byaml\.load\s*\("), "medium",
     "YAML load call detected; loader safety needs review", "Use yaml.safe_load for untrusted YAML and validate the resulting schema."),
]

MANIFEST_NAMES = {
    "requirements.txt", "pyproject.toml", "Pipfile", "Pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Cargo.toml", "Cargo.lock", "go.mod", "Gemfile",
    "Gemfile.lock", "composer.json", "composer.lock",
}


def _safe_member_name(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name


def scan_software_archive(filename: str, data: bytes) -> dict:
    if not filename.lower().endswith(".zip"):
        raise ValueError("Upload a .zip source-code archive. Executables are not run or analyzed.")
    if not data:
        raise ValueError("The uploaded archive is empty.")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive exceeds the 20 MB upload limit.")

    findings = []
    manifests = []
    scanned_files = []
    total_size = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        raise ValueError("The uploaded file is not a valid ZIP archive.")

    with archive:
        entries = [item for item in archive.infolist() if not item.is_dir()]
        if len(entries) > MAX_FILES:
            raise ValueError(f"Archive contains too many files (maximum {MAX_FILES}).")
        for item in entries:
            if not _safe_member_name(item.filename):
                findings.append({
                    "source": "Archive", "file": item.filename, "rule": "unsafe-archive-path",
                    "title": "Unsafe archive path", "severity": "high",
                    "evidence": "The archive contains an absolute or parent-directory path.",
                    "recommendation": "Rebuild the ZIP with normal relative file paths.",
                    "confidence": "high",
                })
                continue
            if item.flag_bits & 0x1:
                continue
            path = PurePosixPath(item.filename)
            if path.suffix.lower() not in ALLOWED_EXTENSIONS and path.name not in MANIFEST_NAMES:
                continue
            if item.file_size > MAX_FILE_BYTES:
                findings.append({
                    "source": "Archive", "file": item.filename, "rule": "file-too-large",
                    "title": "File skipped because it exceeds the per-file limit", "severity": "info",
                    "evidence": f"File size is {item.file_size} bytes; limit is {MAX_FILE_BYTES}.",
                    "recommendation": "Review this file separately with an appropriate tool.",
                    "confidence": "high",
                })
                continue
            total_size += item.file_size
            if total_size > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("Archive expands beyond the 10 MB total source inspection limit.")
            try:
                raw = archive.read(item)
            except (RuntimeError, zipfile.BadZipFile):
                continue
            text = raw.decode("utf-8", errors="replace")
            scanned_files.append(item.filename)
            if path.name in MANIFEST_NAMES:
                manifests.append({"file": item.filename, "type": path.name})
            for rule_id, pattern, severity, title, recommendation in RULES:
                match = pattern.search(text)
                if match:
                    start = max(0, text.rfind("\n", 0, match.start()) + 1)
                    line = text.count("\n", 0, match.start()) + 1
                    excerpt = text[start:text.find("\n", match.start()) if "\n" in text[match.start():] else len(text)].strip()
                    findings.append({
                        "source": "Static analysis", "file": item.filename, "line": line,
                        "rule": rule_id, "title": title, "severity": severity,
                        "evidence": excerpt[:240] or "A matching code pattern was detected.",
                        "recommendation": recommendation, "confidence": "heuristic; manual review required",
                    })

    return {
        "filename": filename,
        "scanned_files": scanned_files,
        "file_count": len(scanned_files),
        "dependency_manifests": manifests,
        "findings": findings,
        "limitations": [
            "This is static pattern matching, not full malware analysis.",
            "Binaries and executable files are not executed or inspected.",
            "Dependency manifests are identified but no live CVE database lookup is performed.",
            "A clean result does not prove that software is safe.",
        ],
    }
