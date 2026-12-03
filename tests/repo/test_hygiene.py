"""Repository hygiene: no secrets or machine-specific paths in tracked files,
and generated files in sync with their sources. CI also runs gitleaks; these
checks are a quick local guard for the patterns most likely in this repo."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

SECRET_PATTERNS = {
    "Teams/Office incoming webhook": re.compile(r"https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[^\s\"']+"),
    "Logic App / Power Automate signed URL": re.compile(r"https://[^\s\"']+\.logic\.azure\.com[^\s\"']*sig=[A-Za-z0-9%_-]{20,}"),
    "Storage account key": re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}"),
    "Client secret value": re.compile(r"(?i)client_?secret\s*[:=]\s*['\"][A-Za-z0-9~._-]{30,}['\"]"),
    "Private key": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}

SKIP_SUFFIXES = {".png", ".jpg", ".ico", ".dll", ".exe"}


def tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout
    return [REPO / line for line in out.splitlines() if line and Path(line).suffix not in SKIP_SUFFIXES]


def test_no_secrets_in_tracked_files():
    hits = []
    for path in tracked_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                hits.append(f"{path.relative_to(REPO)}: {label}")
    assert not hits, hits


def test_no_local_home_paths():
    # Developer-machine paths only; Windows paths inside sample telemetry are expected.
    pattern = re.compile(r"/home/[a-z_][a-z0-9_-]*/|/Users/[A-Za-z]+/")
    hits = []
    for path in tracked_files():
        if path.name == "test_hygiene.py":
            continue
        if pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
            hits.append(str(path.relative_to(REPO)))
    assert not hits, f"machine-specific paths in: {hits}"


def test_generated_rule_templates_are_current():
    result = subprocess.run(
        ["python", "tools/build_rule_templates.py", "--check"], cwd=REPO, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_readme_coverage_table_is_current():
    result = subprocess.run(
        ["python", "tools/render_coverage.py", "--check"], cwd=REPO, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
