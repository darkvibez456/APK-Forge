"""
core/external_tools.py

Thin wrappers around the industry-standard external tools that do the
heavy lifting for full APK reverse engineering:

  - apktool   -> decodes resources + disassembles DEX into Smali
  - jadx      -> decompiles DEX bytecode into readable Java source
  - openssl   -> reads X.509 certificate details out of APK signing files
  - keytool   -> (fallback) alternative certificate reader, ships with JDK

None of these are bundled with APK-Forge — they're proper, well
maintained security tools that Kali Linux already ships in its repos.
This module just detects whether they're installed, calls them safely
via subprocess (no shell=True, no string-built commands), and returns
clean structured results or a helpful "how to install" message.
"""

import shutil
import subprocess
from pathlib import Path

REQUIRED_TOOLS = {
    "apktool": "apt install apktool",
    "jadx": "apt install jadx",
    "openssl": "apt install openssl",
    "keytool": "apt install default-jdk",
}


def which(tool):
    return shutil.which(tool)


def check_tools():
    """Return {tool: path_or_None} for every tool APK-Forge can use."""
    return {tool: which(tool) for tool in REQUIRED_TOOLS}


def missing_tools_message(missing):
    if not missing:
        return ""
    lines = ["Missing external tools (install with apt on Kali/Debian):"]
    for tool in missing:
        lines.append(f"  sudo {REQUIRED_TOOLS[tool]}")
    return "\n".join(lines)


def run(cmd, timeout=600):
    """Run a command safely (list form, no shell) and capture output."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except FileNotFoundError:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": f"{cmd[0]} not found"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "timed out"}


def apktool_decode(apk_path, out_dir, force=True):
    """Decode resources + Smali disassembly via apktool. Returns run() result."""
    if not which("apktool"):
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "apktool not installed"}
    cmd = ["apktool", "d", str(apk_path), "-o", str(out_dir)]
    if force:
        cmd.append("-f")
    return run(cmd)


def jadx_decompile(apk_path, out_dir):
    """Decompile DEX bytecode to readable Java source via jadx."""
    if not which("jadx"):
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "jadx not installed"}
    cmd = ["jadx", "-d", str(out_dir), str(apk_path)]
    return run(cmd)


def openssl_cert_info(cert_path):
    """Read human-readable X.509 details from a META-INF/*.RSA or .DER cert.

    APK v1 signing certs are PKCS#7 blobs; openssl can parse the embedded
    certificate directly with `openssl pkcs7 -print_certs` followed by
    `openssl x509 -text`.
    """
    if not which("openssl"):
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "openssl not installed"}

    extract = run(["openssl", "pkcs7", "-inform", "DER", "-in", str(cert_path), "-print_certs"])
    if not extract["ok"] or not extract["stdout"].strip():
        return extract

    # Feed the extracted PEM certificate back into `openssl x509 -text`
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-fingerprint", "-sha256"],
        input=extract["stdout"], capture_output=True, text=True, timeout=30,
    )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def find_smali_dirs(apktool_output_dir):
    """After apktool decode, list all smali_classesN directories produced."""
    p = Path(apktool_output_dir)
    if not p.exists():
        return []
    return sorted(str(d) for d in p.glob("smali*") if d.is_dir())
