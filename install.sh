#!/usr/bin/env bash
#
# install.sh — sets up APK-Forge's external dependencies on Kali Linux
# (or any Debian/Ubuntu-based distro). APK-Forge's own Python code has
# zero dependencies; this script only installs the well known security
# tools it wraps: apktool, jadx, a JDK (both tools need Java), and
# openssl for certificate inspection.
#
set -e

echo "=============================================="
echo " APK-Forge — dependency installer (Kali/Debian)"
echo "=============================================="

if ! command -v apt >/dev/null 2>&1; then
    echo "[!] This script expects an apt-based distro (Kali, Debian, Ubuntu)."
    echo "    Install apktool, jadx, default-jdk, and openssl manually via"
    echo "    your distro's package manager, then re-run apkforge.py."
    exit 1
fi

echo "[*] Updating package lists..."
sudo apt update -y

echo "[*] Installing Java (required by apktool and jadx)..."
sudo apt install -y default-jdk

echo "[*] Installing apktool..."
sudo apt install -y apktool

echo "[*] Installing jadx..."
sudo apt install -y jadx

echo "[*] Installing openssl..."
sudo apt install -y openssl

echo ""
echo "[+] Done. Verifying installations:"
for tool in java apktool jadx openssl; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  ✓ $tool found: $(command -v "$tool")"
    else
        echo "  ✗ $tool NOT found — install it manually and re-check."
    fi
done

echo ""
echo "You're ready. Try:"
echo "  python3 apkforge.py full /path/to/target.apk -o output/"
