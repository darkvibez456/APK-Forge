"""
core/native_libs.py

Lists native (.so) libraries bundled inside an APK's lib/ directory,
grouped by CPU architecture. Useful for spotting apps that ship native
code (common in both legitimate performance-critical apps and in
malware trying to hide logic outside the easily-decompiled DEX layer).
"""

import zipfile
from pathlib import PurePosixPath

KNOWN_ARCHS = {
    "armeabi-v7a": "ARM 32-bit",
    "arm64-v8a": "ARM 64-bit",
    "x86": "Intel 32-bit",
    "x86_64": "Intel 64-bit",
    "armeabi": "ARM 32-bit (legacy)",
}


def list_native_libs(apk_path):
    """Return {arch: [so_file_names]} for every native library in the APK."""
    result = {}
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            path = PurePosixPath(name)
            if path.suffix == ".so" and len(path.parts) >= 3 and path.parts[0] == "lib":
                arch = path.parts[1]
                result.setdefault(arch, []).append(path.name)
    return result


def summarize(native_libs):
    """Human-readable one-liner per architecture found."""
    lines = []
    for arch, files in sorted(native_libs.items()):
        friendly = KNOWN_ARCHS.get(arch, "Unknown/uncommon arch")
        lines.append(f"{arch} ({friendly}): {len(files)} librar{'y' if len(files)==1 else 'ies'}")
    return lines
