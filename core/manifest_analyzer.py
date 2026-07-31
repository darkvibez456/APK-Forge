"""
core/manifest_analyzer.py

Parses AndroidManifest.xml (via the zero-dependency axml_parser) into
a structured dict: package info, SDK versions, permissions (with risk
classification), dangerous application flags, and declared components.
"""

from . import axml_parser
from .permissions_db import classify, APPLICATION_FLAGS_OF_INTEREST


def analyze(manifest_bytes):
    package = None
    version_name = None
    version_code = None
    min_sdk = None
    target_sdk = None
    permissions = []
    app_flags = []
    components = {"activities": [], "services": [], "receivers": [], "providers": []}
    seen_permissions = set()

    for event in axml_parser.parse(manifest_bytes):
        kind = event[0]
        if kind != "start_tag":
            continue
        _, name, attrs = event

        if name == "manifest":
            package = attrs.get("package")
            version_name = attrs.get("android:versionName")
            version_code = attrs.get("android:versionCode")

        elif name == "uses-sdk":
            min_sdk = attrs.get("android:minSdkVersion")
            target_sdk = attrs.get("android:targetSdkVersion")

        elif name in ("uses-permission", "uses-permission-sdk-23"):
            perm_name = attrs.get("android:name")
            if perm_name and perm_name not in seen_permissions:
                seen_permissions.add(perm_name)
                permissions.append({"name": perm_name, "risk": classify(perm_name)})

        elif name == "application":
            for flag_key, note in APPLICATION_FLAGS_OF_INTEREST.items():
                val = attrs.get(f"android:{flag_key}")
                if val == "true" or (flag_key == "networkSecurityConfig" and val):
                    app_flags.append((flag_key, note))

        elif name in ("activity", "activity-alias"):
            nm = attrs.get("android:name")
            if nm:
                components["activities"].append(nm)
        elif name == "service":
            nm = attrs.get("android:name")
            if nm:
                components["services"].append(nm)
        elif name == "receiver":
            nm = attrs.get("android:name")
            if nm:
                components["receivers"].append(nm)
        elif name == "provider":
            nm = attrs.get("android:name")
            if nm:
                components["providers"].append(nm)

    return {
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "permissions": permissions,
        "app_flags": app_flags,
        "components": components,
    }
