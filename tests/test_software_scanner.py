import io
import zipfile

import pytest

from backend.software_scanner import scan_software_archive


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, source in files.items():
            archive.writestr(name, source)
    return buffer.getvalue()


def test_scans_source_and_detects_risky_patterns():
    archive = make_zip({
        "src/app.py": 'API_KEY = "this-is-a-long-test-secret"\nrequests.get(url, verify=False)\n',
        "requirements.txt": "requests==2.32.0\n",
    })

    result = scan_software_archive("sample.zip", archive)

    assert result["file_count"] == 2
    assert {"file": "requirements.txt", "type": "requirements.txt"} in result["dependency_manifests"]
    rules = {finding["rule"] for finding in result["findings"]}
    assert "hardcoded-secret" in rules
    assert "tls-verification-disabled" in rules


def test_rejects_non_zip_upload():
    with pytest.raises(ValueError, match=r"\.zip"):
        scan_software_archive("program.exe", b"not a zip")


def test_rejects_invalid_zip():
    with pytest.raises(ValueError, match="valid ZIP"):
        scan_software_archive("source.zip", b"not a zip")


def test_reports_unsafe_archive_paths():
    archive = make_zip({"../outside.py": "print('hello')"})
    result = scan_software_archive("source.zip", archive)
    assert any(item["rule"] == "unsafe-archive-path" for item in result["findings"])


def test_does_not_execute_uploaded_source(tmp_path):
    marker = tmp_path / "executed.txt"
    source = f"open({str(marker)!r}, 'w').write('executed')"
    result = scan_software_archive("source.zip", make_zip({"payload.py": source}))
    assert result["file_count"] == 1
    assert not marker.exists()
