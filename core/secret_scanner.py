"""
core/secret_scanner.py

Scans a directory tree (decompiled Java/Smali source, extracted
resources, or the raw APK's strings) for hardcoded secrets and other
strings worth a reviewer's attention: API keys, private keys, tokens,
internal URLs/IPs, and common cloud-provider credential formats.

Pattern-matching only — every hit should still be manually verified,
this is a triage aid, not a guarantee.
"""

import re
from pathlib import Path

# (label, compiled regex) — kept broad but reasonably specific to cut
# down on noise. Order doesn't matter; every pattern is tried per line.
PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Key (heuristic)", re.compile(r"(?i)aws(.{0,20})?(secret|key)['\"]?\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Firebase URL", re.compile(r"https?://[a-zA-Z0-9\-]+\.firebaseio\.com")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Generic Bearer Token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-\._~\+/]{20,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Basic Auth in URL", re.compile(r"https?://[^\s/'\"]+:[^\s/'\"@]+@[^\s'\"]+")),
    ("Hardcoded Password Assignment", re.compile(r"(?i)\b(password|passwd|pwd)\s*=\s*['\"][^'\"]{4,}['\"]")),
    ("Hardcoded Secret/API Key Assignment", re.compile(r"(?i)\b(secret|api_key|apikey|access_token|auth_token)\s*=\s*['\"][^'\"]{6,}['\"]")),
    ("IPv4 Address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("Plaintext HTTP URL", re.compile(r"\bhttp://[^\s'\"]+")),
    ("Base64 Blob (long)", re.compile(r"\b(?:[A-Za-z0-9+/]{4}){20,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")),
]

# File extensions worth scanning when walking a decompiled source tree
TEXT_EXTENSIONS = {".java", ".smali", ".xml", ".json", ".txt", ".properties", ".gradle", ".kt"}

# Lines matching these are almost always false positives / noise and get skipped
NOISE_PATTERNS = [
    re.compile(r"^\s*(//|#|\*)"),           # comments
    re.compile(r"^\s*import\s"),            # import statements
]

MAX_MATCHES_PER_PATTERN = 200  # safety cap so a huge decompile doesn't blow up the report


def _is_noise(line):
    return any(p.search(line) for p in NOISE_PATTERNS)


def scan_text(text, source_label):
    """Scan a single blob of text, return list of finding dicts."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or _is_noise(line):
            continue
        for label, pattern in PATTERNS:
            m = pattern.search(line)
            if m:
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:160] + "..."
                findings.append({
                    "type": label,
                    "source": source_label,
                    "line": lineno,
                    "snippet": snippet,
                })
    return findings


def scan_directory(root_dir, extensions=None, max_file_size=2_000_000):
    """Walk a directory (decompiled source, extracted resources) and scan
    every text-like file for secrets. Skips binaries and huge files.
    """
    extensions = extensions or TEXT_EXTENSIONS
    root = Path(root_dir)
    all_findings = []
    counts = {}

    if not root.exists():
        return all_findings, counts

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in extensions:
            continue
        try:
            if path.stat().st_size > max_file_size:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeDecodeError):
            continue

        rel = str(path.relative_to(root))
        findings = scan_text(text, rel)
        for f in findings:
            counts[f["type"]] = counts.get(f["type"], 0) + 1
        all_findings.extend(findings)

    # Cap volume per pattern type to keep reports readable on noisy codebases
    capped = {}
    final = []
    for f in all_findings:
        capped[f["type"]] = capped.get(f["type"], 0)
        if capped[f["type"]] < MAX_MATCHES_PER_PATTERN:
            final.append(f)
            capped[f["type"]] += 1

    return final, counts
