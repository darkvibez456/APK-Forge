#!/usr/bin/env python3
"""
APK-Forge — Heavy-duty Android APK Reverse Engineering Toolkit
Author: darkvibez456
License: MIT
Target platform: Kali Linux (or any Debian-based distro)

Wraps industry-standard tools (apktool, jadx, openssl) alongside a
zero-dependency manifest parser and a hardcoded-secret scanner into a
single CLI for going from "raw APK" to "readable source + risk report".
"""

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

from core import manifest_analyzer, external_tools, secret_scanner, native_libs, report

VERSION = "1.0.0"

C_RESET = "\033[0m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"
C_GREEN = "\033[92m"
C_RED = "\033[91m"
C_YELLOW = "\033[93m"
C_BOLD = "\033[1m"

BANNER = f"""{C_MAGENTA}
     _    ____  _  __       _____                    
    / \\  |  _ \\| |/ /      |  ___|__  _ __ __ _  ___ 
   / _ \\ | |_) | ' /_____  | |_ / _ \\| '__/ _` |/ _ \\
  / ___ \\|  __/| . \\_____| |  _| (_) | | | (_| |  __/
 /_/   \\_\\_|   |_|\\_\\     |_|  \\___/|_|  \\__, |\\___|
                                          |___/      
{C_RESET}{C_CYAN}        Heavy-Duty Android Reverse Engineering Toolkit  ·  v{VERSION}
        by darkvibez456  ·  github.com/darkvibez456/apk-forge{C_RESET}
"""


def hashes_of(path):
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


def load_manifest(apk_path):
    if not Path(apk_path).exists():
        raise FileNotFoundError(f"No such file: {apk_path}")
    try:
        with zipfile.ZipFile(apk_path) as z:
            try:
                return z.read("AndroidManifest.xml")
            except KeyError:
                raise ValueError("AndroidManifest.xml not found inside the APK.")
    except zipfile.BadZipFile:
        raise ValueError("This does not look like a valid APK/ZIP file (corrupt or wrong format).")


def cmd_manifest(args):
    manifest_bytes = load_manifest(args.apk)
    result = manifest_analyzer.analyze(manifest_bytes)
    report.print_manifest_section(result, use_color=not getattr(args, 'no_color', False))
    if args.json:
        report.write_json_report({"manifest": result}, args.json)
        print(f"\n[+] JSON written to {args.json}")


def cmd_natives(args):
    libs = native_libs.list_native_libs(args.apk)
    report.print_native_libs_section(libs, use_color=not getattr(args, 'no_color', False))


def _c(code, use_color):
    return code if use_color else ""


def cmd_unpack(args):
    uc = not getattr(args, 'no_color', False)
    out_dir = Path(args.output) / "resources"
    print(f"{_c(C_CYAN, uc)}[*] Running apktool...{_c(C_RESET, uc)}")
    res = external_tools.apktool_decode(args.apk, out_dir)
    if res["ok"]:
        print(f"{_c(C_GREEN, uc)}[+] Resources decoded to {out_dir}{_c(C_RESET, uc)}")
    else:
        print(f"{_c(C_RED, uc)}[-] apktool failed: {res['stderr'].strip()}{_c(C_RESET, uc)}")
        missing = [t for t, p in external_tools.check_tools().items() if not p and t == "apktool"]
        if missing:
            print(external_tools.missing_tools_message(missing))


def cmd_decompile(args):
    uc = not getattr(args, 'no_color', False)
    out_dir = Path(args.output) / "sources"
    print(f"{_c(C_CYAN, uc)}[*] Running jadx...{_c(C_RESET, uc)}")
    res = external_tools.jadx_decompile(args.apk, out_dir)
    if res["ok"]:
        print(f"{_c(C_GREEN, uc)}[+] Java source decompiled to {out_dir}{_c(C_RESET, uc)}")
    else:
        print(f"{_c(C_RED, uc)}[-] jadx failed: {res['stderr'].strip()}{_c(C_RESET, uc)}")
        missing = [t for t, p in external_tools.check_tools().items() if not p and t == "jadx"]
        if missing:
            print(external_tools.missing_tools_message(missing))


def cmd_secrets(args):
    uc = not getattr(args, 'no_color', False)
    print(f"{_c(C_CYAN, uc)}[*] Scanning {args.directory} for hardcoded secrets...{_c(C_RESET, uc)}")
    findings, counts = secret_scanner.scan_directory(args.directory)
    report.print_secrets_section(findings, use_color=not getattr(args, 'no_color', False))
    if args.json:
        report.write_json_report({"secrets": findings, "counts": counts}, args.json)
        print(f"\n[+] JSON written to {args.json}")


def cmd_certs(args):
    uc = not getattr(args, 'no_color', False)
    print(f"{_c(C_CYAN, uc)}[*] Reading signing certificate(s)...{_c(C_RESET, uc)}")
    found_any = False
    with zipfile.ZipFile(args.apk) as z:
        for name in z.namelist():
            if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                found_any = True
                tmp_path = Path("/tmp") / Path(name).name
                tmp_path.write_bytes(z.read(name))
                res = external_tools.openssl_cert_info(tmp_path)
                print(f"\n{_c(C_BOLD, uc)}{name}{_c(C_RESET, uc)}")
                if res["ok"]:
                    print(res["stdout"])
                else:
                    print(f"{_c(C_RED, uc)}  Could not parse: {res['stderr'].strip()}{_c(C_RESET, uc)}")
                tmp_path.unlink(missing_ok=True)
    if not found_any:
        print("  No META-INF/*.RSA|DSA|EC signing files found (may be v2/v3-only signed).")


def cmd_full(args):
    uc = not getattr(args, 'no_color', False)
    apk_path = Path(args.apk)
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"{_c(C_CYAN, uc)}[*] Step 1/5 — Manifest analysis{_c(C_RESET, uc)}")
    manifest_bytes = load_manifest(apk_path)
    manifest = manifest_analyzer.analyze(manifest_bytes)

    print(f"{_c(C_CYAN, uc)}[*] Step 2/5 — Native library scan{_c(C_RESET, uc)}")
    libs = native_libs.list_native_libs(apk_path)

    tools_status = {}

    print(f"{_c(C_CYAN, uc)}[*] Step 3/5 — apktool resource decode{_c(C_RESET, uc)}")
    res_dir = out_dir / "resources"
    apktool_res = external_tools.apktool_decode(apk_path, res_dir)
    tools_status["apktool"] = {"ok": apktool_res["ok"], "note": "" if apktool_res["ok"] else apktool_res["stderr"][:200]}

    print(f"{_c(C_CYAN, uc)}[*] Step 4/5 — jadx decompilation{_c(C_RESET, uc)}")
    src_dir = out_dir / "sources"
    jadx_res = external_tools.jadx_decompile(apk_path, src_dir)
    tools_status["jadx"] = {"ok": jadx_res["ok"], "note": "" if jadx_res["ok"] else jadx_res["stderr"][:200]}

    print(f"{_c(C_CYAN, uc)}[*] Step 5/5 — Secret scan across decompiled output{_c(C_RESET, uc)}")
    findings = []
    if jadx_res["ok"]:
        f1, _ = secret_scanner.scan_directory(src_dir)
        findings.extend(f1)
    if apktool_res["ok"]:
        f2, _ = secret_scanner.scan_directory(res_dir)
        findings.extend(f2)
    if not jadx_res["ok"] and not apktool_res["ok"]:
        print(f"{_c(C_YELLOW, uc)}  Skipped — no decompiled output available (tools missing?).{_c(C_RESET, uc)}")

    md5, sha256 = hashes_of(apk_path)
    result = {
        "file_name": apk_path.name,
        "md5": md5,
        "sha256": sha256,
        "manifest": manifest,
        "native_libs": libs,
        "secrets": findings,
        "tools": tools_status,
    }

    print()
    report.build_console_report(result, use_color=not getattr(args, 'no_color', False))

    json_path = out_dir / "report.json"
    html_path = out_dir / "report.html"
    report.write_json_report(result, json_path)
    report.write_html_report(result, html_path)
    print(f"\n{_c(C_GREEN, uc)}[+] Full report saved:{_c(C_RESET, uc)}")
    print(f"    JSON: {json_path}")
    print(f"    HTML: {html_path}")


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="Disable ANSI colour output")
    common.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS, help="Skip the startup banner")

    parser = argparse.ArgumentParser(
        prog="apkforge.py",
        description="APK-Forge — heavy-duty Android APK reverse engineering toolkit.",
        parents=[common],
    )
    parser.add_argument("--version", action="version", version=f"APK-Forge {VERSION}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_manifest = sub.add_parser("manifest", help="Analyze AndroidManifest.xml only (fast)", parents=[common])
    p_manifest.add_argument("apk")
    p_manifest.add_argument("--json", metavar="PATH")
    p_manifest.set_defaults(func=cmd_manifest)

    p_natives = sub.add_parser("natives", help="List native (.so) libraries", parents=[common])
    p_natives.add_argument("apk")
    p_natives.set_defaults(func=cmd_natives)

    p_unpack = sub.add_parser("unpack", help="Decode resources + Smali via apktool", parents=[common])
    p_unpack.add_argument("apk")
    p_unpack.add_argument("-o", "--output", default="apkforge_out")
    p_unpack.set_defaults(func=cmd_unpack)

    p_decompile = sub.add_parser("decompile", help="Decompile DEX to Java via jadx", parents=[common])
    p_decompile.add_argument("apk")
    p_decompile.add_argument("-o", "--output", default="apkforge_out")
    p_decompile.set_defaults(func=cmd_decompile)

    p_secrets = sub.add_parser("secrets", help="Scan a directory (decompiled output) for hardcoded secrets", parents=[common])
    p_secrets.add_argument("directory")
    p_secrets.add_argument("--json", metavar="PATH")
    p_secrets.set_defaults(func=cmd_secrets)

    p_certs = sub.add_parser("certs", help="Read signing certificate details via openssl", parents=[common])
    p_certs.add_argument("apk")
    p_certs.set_defaults(func=cmd_certs)

    p_full = sub.add_parser("full", help="Run everything: manifest, natives, unpack, decompile, secrets, report", parents=[common])
    p_full.add_argument("apk")
    p_full.add_argument("-o", "--output", default="apkforge_out")
    p_full.set_defaults(func=cmd_full)

    args = parser.parse_args()

    if not getattr(args, 'no_banner', False):
        print(BANNER)

    try:
        args.func(args)
    except (FileNotFoundError, ValueError) as e:
        print(f"{C_RED}[error] {e}{C_RESET}", file=sys.stderr)
        sys.exit(1)
    except zipfile.BadZipFile:
        print(f"{C_RED}[error] This does not look like a valid APK/ZIP file (corrupt or wrong format).{C_RESET}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n{C_YELLOW}[!] Interrupted by user.{C_RESET}", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
