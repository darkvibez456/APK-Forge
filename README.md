<div align="center">

```
     _    ____  _  __       _____
    / \  |  _ \| |/ /      |  ___|__  _ __ __ _  ___
   / _ \ | |_) | ' /_____  | |_ / _ \| '__/ _` |/ _ \
  / ___ \|  __/| . \_____| |  _| (_) | | | (_| |  __/
 /_/   \_\_|   |_|\_\     |_|  \___/|_|  \__, |\___|
                                          |___/
```

### Heavy-Duty Android APK Reverse Engineering Toolkit

[![Platform](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-557C94.svg)](https://www.kali.org/)
[![Python](https://img.shields.io/badge/python-3.7%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Made by](https://img.shields.io/badge/made%20by-darkvibez456-8a2be2.svg)](https://github.com/darkvibez456)

**Go from a raw `.apk` file to readable Java source, decoded resources, flagged secrets, and a full HTML report — in one command.**

</div>

---

## ✨ What it does

APK-Forge is the **deep-dive companion** to a quick permission scan — it
goes past the manifest and into the actual code, wrapping the
industry-standard reverse engineering toolchain into one clean CLI:

| Module | What it does |
|---|---|
| 📜 **Manifest Analyzer** | Zero-dependency binary XML (AXML) parser — permissions risk-scored, dangerous flags, components |
| 🧬 **apktool integration** | Decodes resources + disassembles DEX into Smali |
| ☕ **jadx integration** | Decompiles DEX bytecode into readable **Java source** |
| 🔑 **Secret Scanner** | Regex engine flags hardcoded API keys, tokens, passwords, private keys, plaintext URLs across the entire decompiled tree |
| 🧩 **Native Library Scanner** | Lists every `.so` file by CPU architecture |
| ✍️ **Certificate Reader** | Pulls signer, validity, and fingerprint out of the signing cert via openssl |
| 📊 **Unified Report** | One HTML report tying every module's findings together |

Everything except the wrapped external tools (`apktool`, `jadx`,
`openssl`) is pure Python standard library — no `pip install` required
for the core logic.

---

## 🖥️ Sample output

```
------------------------------------------------------------
Manifest & Permissions
------------------------------------------------------------
  Package     : com.example.app
  Version     : 3.2.1 (code 47)
  Min/Target SDK : 24 / 34

  Flags:
   [!] allowBackup — allowBackup=true lets app data be extracted via adb backup...

  Permissions (6):
   [CRITICAL] android.permission.READ_SMS
   [HIGH    ] android.permission.CAMERA
   [MEDIUM  ] android.permission.ACCESS_COARSE_LOCATION
   [LOW     ] android.permission.INTERNET

  Components:
   Activities  : 4
   Services    : 1
   Receivers   : 2
   Providers   : 0

------------------------------------------------------------
Native Libraries
------------------------------------------------------------
  arm64-v8a     : 3 libraries
     - libnative-lib.so
     - libcrypto.so
     - libssl.so
  armeabi-v7a   : 3 libraries

------------------------------------------------------------
Secret / Sensitive String Scan (2 findings)
------------------------------------------------------------
  [Google API Key] sources/com/example/Config.java:22
     public static final String API_KEY = "AIzaSyD...";
  [Plaintext HTTP URL] resources/res/values/strings.xml:8
     <string name="api_base">http://api.example.com/v1</string>

------------------------------------------------------------
External Tool Runs
------------------------------------------------------------
  apktool     : OK
  jadx        : OK

[+] Full report saved:
    JSON: apkforge_out/report.json
    HTML: apkforge_out/report.html
```

The HTML report renders all of this as a shareable dark-themed page —
same visual language as [APK-Sentinel](https://github.com/darkvibez456/apk-sentinel).

---

## 🚀 Installation (Kali Linux)

APK-Forge's own code needs nothing beyond Python 3.7+. The tools it
*wraps* — apktool, jadx, openssl — need to be installed at the OS
level. One command does it:

```bash
git clone https://github.com/darkvibez456/apk-forge.git
cd apk-forge
chmod +x install.sh
./install.sh
```

`install.sh` installs `default-jdk`, `apktool`, `jadx`, and `openssl`
via `apt` and verifies each one afterward. All four are standard Kali
repo packages — nothing sketchy, nothing manually compiled.

Prefer to install by hand?
```bash
sudo apt update
sudo apt install -y default-jdk apktool jadx openssl
```

---

## 🔧 Usage

### Quick manifest-only scan (fast, no external tools needed)
```bash
python3 apkforge.py manifest target.apk
python3 apkforge.py manifest target.apk --json manifest.json
```

### List native libraries
```bash
python3 apkforge.py natives target.apk
```

### Decode resources + Smali (apktool)
```bash
python3 apkforge.py unpack target.apk -o output/
```

### Decompile to readable Java (jadx)
```bash
python3 apkforge.py decompile target.apk -o output/
```

### Scan any directory for hardcoded secrets
```bash
python3 apkforge.py secrets output/sources/
python3 apkforge.py secrets output/sources/ --json secrets.json
```

### Read the signing certificate
```bash
python3 apkforge.py certs target.apk
```

### 🔥 Run everything — the full pipeline
```bash
python3 apkforge.py full target.apk -o output/
```
This runs manifest analysis → native lib scan → apktool → jadx →
secret scan across all decompiled output → writes `output/report.json`
and `output/report.html`.

### Global flags
| Flag | Description |
|---|---|
| `--no-color` | Disable ANSI colour (useful for CI logs) |
| `--no-banner` | Skip the startup banner |
| `--version` | Print the tool version |

---

## 🏗️ Project structure

```
apk-forge/
├── apkforge.py            # CLI entry point (all subcommands)
├── core/
│   ├── axml_parser.py     # Pure-Python Android binary XML decoder
│   ├── manifest_analyzer.py
│   ├── permissions_db.py  # Permission risk classification table
│   ├── external_tools.py  # apktool / jadx / openssl subprocess wrappers
│   ├── secret_scanner.py  # Regex-based hardcoded secret detector
│   ├── native_libs.py     # .so file scanner
│   └── report.py          # Console / JSON / HTML rendering
├── assets/banner.txt
├── install.sh              # One-shot Kali/Debian dependency installer
├── requirements.txt
├── LICENSE
└── README.md
```

---

## 🧠 Design notes

- **The manifest parser is from scratch.** `AndroidManifest.xml` inside
  a compiled APK is binary (AXML format, per AOSP's `ResourceTypes.h`),
  not plain text. `core/axml_parser.py` decodes the string pool and
  element chunks directly — no `androguard` dependency for this part.
- **External tools are called safely.** Every `apktool`/`jadx`/`openssl`
  invocation goes through `subprocess.run()` with a list-form command
  (never `shell=True`, never string-built commands), and every failure
  path is caught and reported instead of crashing.
- **The secret scanner is a triage aid, not a guarantee.** It's
  pattern-based (regex for AWS keys, JWTs, private key blocks, hardcoded
  passwords, etc.) — every hit should be manually verified.

---

## ⚠️ Disclaimer

APK-Forge is built for **security research, malware analysis, and
authorized testing** of applications you own or have explicit
permission to assess. It does not install, execute, or modify the
target APK — apktool/jadx only *read* and *decode* it.

Use it responsibly and within the bounds of applicable law and any
authorized-testing or responsible-disclosure agreement you're working
under.

---

## 🤝 Contributing

PRs welcome — more secret patterns, additional manifest flags, DEX-level
static analysis (opcodes, string xrefs), or CI integration are all fair
game.

---

## 📄 License

Released under the [MIT License](LICENSE).

---

<div align="center">

Built with 🖤 by **[darkvibez456](https://github.com/darkvibez456)**

</div>
