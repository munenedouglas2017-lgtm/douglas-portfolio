#!/usr/bin/env python3
"""Recover byte-exact Vercel production source without deploying anything."""
import hashlib
import json
import re
import shutil
import tempfile
import urllib.request
import zipfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "RECOVERY_MANIFEST.json").read_text())
SRC = ROOT / "src"
ZIP = ROOT / MANIFEST["zip_name"]

class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if d.get("id"):
            self.ids.add(d["id"])
        if tag in ("a", "img", "script", "link"):
            key = "href" if tag in ("a", "link") else "src"
            if d.get(key):
                self.urls.append(d[key])

def audit(files):
    pages = {}
    for name in ["index.html", "work.html", "security/bimadesk.html",
                 "security/md-creator-hub.html", "security/security-engineering.html"]:
        p = Links()
        p.feed(files[name].decode("utf-8"))
        missing = []
        for uri in p.urls:
            if uri.startswith("#"):
                if len(uri) > 1 and uri[1:] not in p.ids:
                    missing.append(uri)
                continue
            if uri.startswith(("https://", "http://", "mailto:", "tel:", "data:", "?")):
                continue
            local = uri.split("?", 1)[0].split("#", 1)[0].lstrip("/")
            if local and local not in files and local + ".html" not in files:
                missing.append(uri)
        if missing:
            raise RuntimeError("Broken local URLs in " + name + ": " + str(missing))
        pages[name] = {"links_checked": len(p.urls), "missing": 0}
    if not files["Douglas_Kariuki_Munene_CV.pdf"].startswith(b"%PDF-"):
        raise RuntimeError("Invalid PDF header")
    p = json.loads(files["portfolio-data/projects.json"])
    json.loads(files["vercel.json"])
    json.loads(files["site.webmanifest"])
    for name, content in files.items():
        if name.endswith((".html", ".css", ".json", ".webmanifest")):
            s = content.decode("utf-8")
            patterns = [
                r"(?i)(?:ghp_|gho_|ghu_|github_pat_)[A-Za-z0-9_]{12,}",
                r"sk-(?:live|test|proj)-[A-Za-z0-9_-]{16,}",
                r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            ]
            if any(re.search(x, s) for x in patterns):
                raise RuntimeError("Possible credential in " + name)
    return {"page_links": pages, "projects": len(p["projects"]),
            "pdf_header": "PASS", "secret_pattern_scan": "PASS"}

def run():
    recovered = {}
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for spec in MANIFEST["files"]:
            name = spec["path"]
            if name.startswith(("/", ".")) or ".." in Path(name).parts:
                raise RuntimeError("Unsafe path: " + name)
            if name == "vercel.json":
                data = (SRC / name).read_bytes()
            else:
                url = MANIFEST["production_url"].rstrip("/") + "/" + name
                req = urllib.request.Request(
                    url, headers={"User-Agent": "Douglas-Portfolio-Source-Recovery/1.0"})
                with urllib.request.urlopen(req, timeout=45) as response:
                    if response.status != 200:
                        raise RuntimeError("Failed to retrieve " + url)
                    data = response.read()
            digest = hashlib.sha1(data).hexdigest()
            if digest != spec["sha1"] or len(data) != spec["bytes"]:
                raise RuntimeError("Source file changed or corrupted: " + name)
            recovered[name] = data
            dst = stage / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            print("Verified", name, len(data), digest, flush=True)
        if len(recovered) != MANIFEST["file_count"]:
            raise RuntimeError("Incomplete snapshot")
        results = audit(recovered)
        with zipfile.ZipFile(ZIP, "w") as z:
            for name, contents in sorted(recovered.items()):
                entry = zipfile.ZipInfo("src/" + name, (1980, 1, 1, 0, 0, 0))
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = 0o644 << 16
                entry.create_system = 3
                z.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED,
                           compresslevel=9)
        with zipfile.ZipFile(ZIP) as z:
            if z.testzip() or set(z.namelist()) != {"src/" + k for k in recovered}:
                raise RuntimeError("Archive integrity or inventory failed")
            for name, contents in recovered.items():
                if z.read("src/" + name) != contents:
                    raise RuntimeError("ZIP source mismatch: " + name)
        if SRC.exists():
            shutil.rmtree(SRC)
        shutil.copytree(stage, SRC)
    report = {
        "vercel_deployment_id": MANIFEST["deployment_id"],
        "source_file_count": len(recovered),
        "raw_bytes": sum(len(x) for x in recovered.values()),
        "zip_file": ZIP.name,
        "zip_bytes": ZIP.stat().st_size,
        "zip_sha256": hashlib.sha256(ZIP.read_bytes()).hexdigest(),
        "source_files": sorted(recovered),
        "verification": results,
        "production_deployment_modified": False,
    }
    (ROOT / "RECOVERY_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")
    (ROOT / "README.md").write_text(
        "# Douglas Portfolio - recovered production source\n\n"
        "The original deployment files are in src/. To preview, run:\n\n"
        "    cd src\n    python3 -m http.server 8000\n\n"
        "The ZIP contains the same original 16 deployment files under src/.\n"
        "See RECOVERY_MANIFEST.json and RECOVERY_REPORT.json for checksums.\n"
        "No production Vercel deployment was modified.\n")
    print("ARCHIVE", ZIP.stat().st_size, report["zip_sha256"], flush=True)
    print("VERIFICATION PASSED", results, flush=True)

if __name__ == "__main__":
    run()
