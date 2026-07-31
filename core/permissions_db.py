"""
core/permissions_db.py

A lookup table classifying common Android manifest permissions by
protection level / risk category, based on the public Android
permission model (normal, dangerous, signature).

This is used by the analyzer to flag permissions that deserve a closer
look during a security review.
"""

# Risk buckets used for coloured console output and the HTML report.
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

PERMISSION_RISK = {
    # --- Location ---
    "android.permission.ACCESS_FINE_LOCATION": HIGH,
    "android.permission.ACCESS_COARSE_LOCATION": MEDIUM,
    "android.permission.ACCESS_BACKGROUND_LOCATION": CRITICAL,

    # --- Messaging / Calls ---
    "android.permission.READ_SMS": CRITICAL,
    "android.permission.SEND_SMS": CRITICAL,
    "android.permission.RECEIVE_SMS": CRITICAL,
    "android.permission.RECEIVE_MMS": HIGH,
    "android.permission.READ_CALL_LOG": CRITICAL,
    "android.permission.WRITE_CALL_LOG": HIGH,
    "android.permission.CALL_PHONE": HIGH,
    "android.permission.PROCESS_OUTGOING_CALLS": HIGH,
    "android.permission.ANSWER_PHONE_CALLS": HIGH,

    # --- Contacts / Accounts ---
    "android.permission.READ_CONTACTS": HIGH,
    "android.permission.WRITE_CONTACTS": MEDIUM,
    "android.permission.GET_ACCOUNTS": MEDIUM,
    "android.permission.MANAGE_ACCOUNTS": HIGH,
    "android.permission.AUTHENTICATE_ACCOUNTS": MEDIUM,

    # --- Media / Sensors ---
    "android.permission.CAMERA": HIGH,
    "android.permission.RECORD_AUDIO": HIGH,
    "android.permission.BODY_SENSORS": MEDIUM,
    "android.permission.ACTIVITY_RECOGNITION": LOW,

    # --- Storage ---
    "android.permission.READ_EXTERNAL_STORAGE": MEDIUM,
    "android.permission.WRITE_EXTERNAL_STORAGE": MEDIUM,
    "android.permission.MANAGE_EXTERNAL_STORAGE": CRITICAL,

    # --- System / Device control ---
    "android.permission.SYSTEM_ALERT_WINDOW": HIGH,
    "android.permission.WRITE_SETTINGS": HIGH,
    "android.permission.REQUEST_INSTALL_PACKAGES": CRITICAL,
    "android.permission.BIND_DEVICE_ADMIN": CRITICAL,
    "android.permission.BIND_ACCESSIBILITY_SERVICE": CRITICAL,
    "android.permission.PACKAGE_USAGE_STATS": HIGH,
    "android.permission.QUERY_ALL_PACKAGES": MEDIUM,
    "android.permission.REQUEST_DELETE_PACKAGES": MEDIUM,
    "android.permission.DELETE_PACKAGES": CRITICAL,
    "android.permission.INSTALL_PACKAGES": CRITICAL,
    "android.permission.CHANGE_WIFI_STATE": LOW,
    "android.permission.BLUETOOTH_ADMIN": LOW,
    "android.permission.DISABLE_KEYGUARD": HIGH,
    "android.permission.WAKE_LOCK": LOW,
    "android.permission.FOREGROUND_SERVICE": LOW,
    "android.permission.SCHEDULE_EXACT_ALARM": LOW,

    # --- Network ---
    "android.permission.INTERNET": LOW,
    "android.permission.ACCESS_NETWORK_STATE": LOW,
    "android.permission.ACCESS_WIFI_STATE": LOW,

    # --- Biometrics ---
    "android.permission.USE_BIOMETRIC": MEDIUM,
    "android.permission.USE_FINGERPRINT": MEDIUM,
}

# Attributes/flags on <application> that are worth flagging when present.
APPLICATION_FLAGS_OF_INTEREST = {
    "debuggable": "App is built with debuggable=true — must never ship to production.",
    "allowBackup": "allowBackup=true lets app data be extracted via adb backup on older Android versions.",
    "usesCleartextTraffic": "usesCleartextTraffic=true permits unencrypted HTTP traffic.",
    "networkSecurityConfig": "Custom network security config present — review trust anchors.",
    "testOnly": "testOnly=true — package is flagged as a test build.",
}


def classify(permission_name: str) -> str:
    """Return a risk bucket for a permission, defaulting to LOW/unknown."""
    return PERMISSION_RISK.get(permission_name, "UNKNOWN")
