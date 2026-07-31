"""
core/report.py

Combines results from manifest_analyzer, secret_scanner, native_libs,
and external_tools into a single structured result dict, and renders
it as coloured console output, JSON, or a self-contained dark-themed
HTML report.
"""

import json
import html as html_lib
from datetime import datetime, timezone

from .permissions_db import CRITICAL, HIGH, MEDIUM, LOW

RISK_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, "UNKNOWN": 4}


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    ORANGE = "\033[38;5;208m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    BLUE = "\033[94m"
    GREY = "\033[90m"


RISK_COLOR = {CRITICAL: C.RED, HIGH: C.ORANGE, MEDIUM: C.YELLOW, LOW: C.GREEN, "UNKNOWN": C.GREY}


def _sorted_permissions(permissions):
    return sorted(permissions, key=lambda p: RISK_ORDER.get(p["risk"], 9))


def section(title, use_color=True):
    R = C.RESET if use_color else ""
    B = C.BOLD if use_color else ""
    CY = C.CYAN if use_color else ""
    line = "-" * 60
    print(f"{CY}{line}{R}")
    print(f"{B}{title}{R}")
    print(f"{CY}{line}{R}")


def print_manifest_section(manifest, use_color=True):
    def col(c):
        return c if use_color else ""
    R = C.RESET if use_color else ""

    section("Manifest & Permissions", use_color)
    print(f"  Package     : {manifest['package'] or 'unknown'}")
    print(f"  Version     : {manifest['version_name'] or '?'} (code {manifest['version_code'] or '?'})")
    print(f"  Min/Target SDK : {manifest['min_sdk'] or '?'} / {manifest['target_sdk'] or '?'}")
    print()
    if manifest["app_flags"]:
        print(f"  {col(C.BOLD)}Flags:{R}")
        for flag, note in manifest["app_flags"]:
            print(f"   {col(C.ORANGE)}[!]{R} {flag} \u2014 {note}")
    print()
    print(f"  {col(C.BOLD)}Permissions ({len(manifest['permissions'])}):{R}")
    for p in _sorted_permissions(manifest["permissions"]):
        color = RISK_COLOR.get(p["risk"], "")
        print(f"   {col(color)}[{p['risk']:<8}]{R} {p['name']}")
    print()
    print(f"  {col(C.BOLD)}Components:{R}")
    for kind in ("activities", "services", "receivers", "providers"):
        print(f"   {kind.capitalize():<12}: {len(manifest['components'].get(kind, []))}")


def print_native_libs_section(native_libs, use_color=True):
    section("Native Libraries", use_color)
    if not native_libs:
        print("  No native (.so) libraries found.")
        return
    for arch, files in sorted(native_libs.items()):
        print(f"  {arch:<14}: {len(files)} librar{'y' if len(files) == 1 else 'ies'}")
        for f in files[:10]:
            print(f"     - {f}")
        if len(files) > 10:
            print(f"     ... and {len(files) - 10} more")


def print_secrets_section(findings, use_color=True):
    def col(c):
        return c if use_color else ""
    R = C.RESET if use_color else ""

    section(f"Secret / Sensitive String Scan ({len(findings)} findings)", use_color)
    if not findings:
        print(f"  {col(C.GREEN)}No obvious hardcoded secrets matched the scan patterns.{R}")
        print("  (Pattern-based \u2014 always verify manually, this is a triage aid, not a guarantee.)")
        return
    for f in findings[:100]:
        print(f"  {col(C.RED)}[{f['type']}]{R} {f['source']}:{f['line']}")
        print(f"     {col(C.DIM)}{f['snippet']}{R}")
    if len(findings) > 100:
        print(f"  ... and {len(findings) - 100} more (see the full report file)")


def print_tools_section(tool_results, use_color=True):
    def col(c):
        return c if use_color else ""
    R = C.RESET if use_color else ""

    section("External Tool Runs", use_color)
    for name, res in tool_results.items():
        status = f"{col(C.GREEN)}OK{R}" if res.get("ok") else f"{col(C.RED)}FAILED{R}"
        print(f"  {name:<12}: {status}  {res.get('note', '')}")


def build_console_report(result, use_color=True):
    print_manifest_section(result["manifest"], use_color)
    print()
    print_native_libs_section(result.get("native_libs", {}), use_color)
    print()
    if "secrets" in result:
        print_secrets_section(result["secrets"], use_color)
        print()
    if "tools" in result:
        print_tools_section(result["tools"], use_color)


def write_json_report(result, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)


def write_html_report(result, path):
    def esc(s):
        return html_lib.escape(str(s)) if s is not None else "?"

    manifest = result["manifest"]
    perm_rows = "\n".join(
        f'<tr class="risk-{p["risk"].lower()}"><td>{esc(p["risk"])}</td><td>{esc(p["name"])}</td></tr>'
        for p in _sorted_permissions(manifest["permissions"])
    )
    flag_rows = "\n".join(
        f"<li><strong>{esc(flag)}</strong> \u2014 {esc(note)}</li>" for flag, note in manifest["app_flags"]
    ) or "<li>None of the watched flags were set.</li>"

    def comp_list(kind):
        items = manifest["components"].get(kind, [])
        return "\n".join(f"<li>{esc(i)}</li>" for i in items) or "<li><em>none</em></li>"

    native_libs = result.get("native_libs", {})
    native_rows = "\n".join(
        f"<li><strong>{esc(arch)}</strong>: {len(files)} librar{'y' if len(files)==1 else 'ies'} "
        f"({', '.join(esc(f) for f in files[:6])}{', ...' if len(files) > 6 else ''})</li>"
        for arch, files in sorted(native_libs.items())
    ) or "<li><em>none found</em></li>"

    secrets = result.get("secrets", [])
    secret_rows = "\n".join(
        f'<tr><td class="sev">{esc(s["type"])}</td><td>{esc(s["source"])}:{esc(s["line"])}</td>'
        f'<td><code>{esc(s["snippet"])}</code></td></tr>'
        for s in secrets[:300]
    ) or '<tr><td colspan="3"><em>No matches \u2014 verify manually regardless.</em></td></tr>'

    tools = result.get("tools", {})
    tool_rows = "\n".join(
        f'<li><strong>{esc(name)}</strong>: {"OK" if res.get("ok") else "Failed"} {esc(res.get("note",""))}</li>'
        for name, res in tools.items()
    ) or "<li><em>no external tools run</em></li>"

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>APK-Forge Report \u2014 {esc(manifest['package'])}</title>
<style>
  :root {{
    --bg:#0b0f14; --panel:#121821; --text:#e6edf3; --muted:#8b98a5; --accent:#3fb2f6;
    --critical:#ff4d4f; --high:#ff9f43; --medium:#ffd43b; --low:#51cf66;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:'Segoe UI',Roboto,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:32px; }}
  .container {{ max-width:960px; margin:0 auto; }}
  h1 {{ font-size:22px; color:var(--accent); margin-bottom:4px; }}
  .subtitle {{ color:var(--muted); margin-bottom:24px; font-size:13px; }}
  .card {{ background:var(--panel); border:1px solid #1e2733; border-radius:10px; padding:20px; margin-bottom:20px; }}
  .card h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted);
    margin:0 0 14px 0; border-bottom:1px solid #1e2733; padding-bottom:8px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  td {{ padding:6px 8px; border-bottom:1px solid #1a212b; vertical-align:top; }}
  .risk-critical td:first-child {{ color:var(--critical); font-weight:600; }}
  .risk-high td:first-child {{ color:var(--high); font-weight:600; }}
  .risk-medium td:first-child {{ color:var(--medium); font-weight:600; }}
  .risk-low td:first-child {{ color:var(--low); font-weight:600; }}
  .risk-unknown td:first-child {{ color:var(--muted); }}
  .sev {{ color:var(--critical); font-weight:600; white-space:nowrap; }}
  code {{ color:#d7ba7d; word-break:break-all; }}
  ul {{ margin:0; padding-left:18px; font-size:13px; }}
  li {{ margin-bottom:6px; }}
  .meta-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:8px 24px; font-size:13px; }}
  .meta-grid div span {{ color:var(--muted); }}
  .cols {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; }}
  footer {{ color:var(--muted); font-size:12px; text-align:center; margin-top:12px; }}
</style>
</head>
<body>
<div class="container">
  <h1>APK-Forge \u2014 Reverse Engineering Report</h1>
  <div class="subtitle">Generated {esc(generated)}</div>

  <div class="card">
    <h2>Package Info</h2>
    <div class="meta-grid">
      <div><span>Package:</span> {esc(manifest['package'])}</div>
      <div><span>Version:</span> {esc(manifest['version_name'])} (code {esc(manifest['version_code'])})</div>
      <div><span>Min SDK:</span> {esc(manifest['min_sdk'])}</div>
      <div><span>Target SDK:</span> {esc(manifest['target_sdk'])}</div>
    </div>
  </div>

  <div class="card"><h2>Application Flags</h2><ul>{flag_rows}</ul></div>

  <div class="card">
    <h2>Permissions ({len(manifest['permissions'])})</h2>
    <table>{perm_rows}</table>
  </div>

  <div class="card">
    <h2>Components</h2>
    <div class="cols">
      <div><strong>Activities</strong><ul>{comp_list('activities')}</ul></div>
      <div><strong>Services</strong><ul>{comp_list('services')}</ul></div>
      <div><strong>Receivers</strong><ul>{comp_list('receivers')}</ul></div>
      <div><strong>Providers</strong><ul>{comp_list('providers')}</ul></div>
    </div>
  </div>

  <div class="card"><h2>Native Libraries</h2><ul>{native_rows}</ul></div>

  <div class="card">
    <h2>Secret / Sensitive String Scan ({len(secrets)} findings)</h2>
    <table><tr><td><strong>Type</strong></td><td><strong>Location</strong></td><td><strong>Snippet</strong></td></tr>{secret_rows}</table>
  </div>

  <div class="card"><h2>External Tool Runs</h2><ul>{tool_rows}</ul></div>

  <footer>Generated by APK-Forge \u2014 github.com/darkvibez456/apk-forge</footer>
</div>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
