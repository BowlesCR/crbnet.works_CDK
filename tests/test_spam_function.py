import json
import shutil
import subprocess
from pathlib import Path

import pytest

FUNCTION_FILE = Path(__file__).parent.parent / "crbnetworks" / "SpamFunction.js"

BLOCKED = [
    "/.env",
    "/sitemap.txt",
    "/humans.txt",
    "/.git/config",
    "/wp-login.php",
    "/wp-admin/",
    "/phpmyadmin/index.php",
    "/index.php",
    "/config.yml",
    "/js/app.js",
    "/package.json",
    "//double-slash",
    "/Admin/",  # matching is case-insensitive
    # Top probes that reached S3 in the Nov 2026 CloudFront popular-objects report
    "/login",
    "/contact",
    "/api/session/properties",
    "/cms/",
    "/news/",
    "/press/",
    "/site/",
    "/uploads/",
]

ALLOWED = [
    "/",
    "/index.html",
    "/privacy.html",
    "/error.html",
    "/css/custom.css",
    "/css/bootstrap4-neon-glow.min.css",
    "/favicon-32x32.png",
    "/apple-touch-icon.png",
    "/site.webmanifest",
    # Everything else the site serves (html/ in the bucket, Dec 2026)
    "/tesla.html",
    "/robots.txt",
    "/styles.css",
    "/icon.svg",
    "/favicon.ico",
    "/favicon-16x16.png",
    "/android-chrome-192x192.png",
    "/android-chrome-512x512.png",
    "/images/example.png",
]


def run_handler(uris: list[str]) -> dict[str, int | None]:
    """Run SpamFunction.js under Node and return the status code per URI (None = passed through)."""
    harness = (
        FUNCTION_FILE.read_text()
        + "\nconst uris = JSON.parse(process.argv[1]);\n"
        + "const out = {};\n"
        + "for (const uri of uris) { const r = handler({request: {uri}}); out[uri] = r.statusCode ?? null; }\n"
        + "console.log(JSON.stringify(out));\n"
    )
    result = subprocess.run(["node", "-e", harness, json.dumps(uris)], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is required to run the CloudFront function")


def test_blocked_paths():
    results = run_handler(BLOCKED)
    assert {uri: code for uri, code in results.items() if code != 204} == {}


def test_allowed_paths():
    results = run_handler(ALLOWED)
    assert {uri: code for uri, code in results.items() if code is not None} == {}
