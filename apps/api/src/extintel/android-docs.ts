import type { AndroidDocEntry } from "./types.js";

const ANDROID_DOCS_CATALOG: AndroidDocEntry[] = [
  {
    key: "android.permission.CAMERA",
    category: "permission",
    title: "CAMERA Permission",
    summary: "Allows an application to access device camera hardware to capture photos and video.",
    securityNote: "Dangerous (runtime) permission. Legitimate for scanning/media apps; verify actual camera API call sites before assessing risk.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#CAMERA",
    source: "offline-curated-reference",
  },
  {
    key: "android.permission.INTERNET",
    category: "permission",
    title: "INTERNET Permission",
    summary: "Allows applications to open network sockets.",
    securityNote: "Normal (install-time) permission. Does not guarantee traffic is encrypted — inspect Network Security Config and URLs.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#INTERNET",
    source: "offline-curated-reference",
  },
  {
    key: "android.permission.ACCESS_FINE_LOCATION",
    category: "permission",
    title: "ACCESS_FINE_LOCATION Permission",
    summary: "Allows an app to access precise location (GPS/Wi-Fi/cell triangulation).",
    securityNote: "Dangerous (runtime) permission. High privacy sensitivity when combined with background location or network egress.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#ACCESS_FINE_LOCATION",
    source: "offline-curated-reference",
  },
  {
    key: "android.permission.READ_CONTACTS",
    category: "permission",
    title: "READ_CONTACTS Permission",
    summary: "Allows an application to read the user's contacts data.",
    securityNote: "Dangerous (runtime) permission. Review justification relative to the app's stated purpose.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#READ_CONTACTS",
    source: "offline-curated-reference",
  },
  {
    key: "android.permission.READ_SMS",
    category: "permission",
    title: "READ_SMS Permission",
    summary: "Allows an application to read SMS messages on the device.",
    securityNote: "Restricted dangerous permission heavily scrutinized by app stores due to OTP/2FA exposure risk.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#READ_SMS",
    source: "offline-curated-reference",
  },
  {
    key: "android.permission.REQUEST_INSTALL_PACKAGES",
    category: "permission",
    title: "REQUEST_INSTALL_PACKAGES Permission",
    summary: "Allows an application to request installation of APK packages.",
    securityNote: "Special app access permission. Warrants verification of signature and integrity checks on downloaded packages.",
    officialUrl: "https://developer.android.com/reference/android/Manifest.permission#REQUEST_INSTALL_PACKAGES",
    source: "offline-curated-reference",
  },
  {
    key: "android:debuggable",
    category: "manifest",
    title: "android:debuggable",
    summary: "Determines whether the application can be debugged even on user-mode devices.",
    securityNote: "Must be false (omitted) in production releases. When true, JDWP debuggers and run-as inspection are enabled.",
    officialUrl: "https://developer.android.com/guide/topics/manifest/application-element#debug",
    source: "offline-curated-reference",
  },
  {
    key: "android:allowBackup",
    category: "manifest",
    title: "android:allowBackup",
    summary: "Controls whether the app participates in Android backup and restore infrastructure.",
    securityNote: "Set false or configure explicit fullBackupContent / dataExtractionRules to exclude tokens and sensitive local files.",
    officialUrl: "https://developer.android.com/guide/topics/manifest/application-element#allowbackup",
    source: "offline-curated-reference",
  },
  {
    key: "android:exported",
    category: "manifest",
    title: "android:exported (Components)",
    summary: "Controls whether an activity, service, receiver, or provider can be launched or accessed by other apps.",
    securityNote: "Mandatory explicit declaration on Android 12+ (API 31+) when intent-filters are present. Protect exported IPC components with permissions and input validation.",
    officialUrl: "https://developer.android.com/guide/topics/manifest/activity-element#exported",
    source: "offline-curated-reference",
  },
  {
    key: "network_security_config",
    category: "network",
    title: "Network Security Configuration",
    summary: "Declarative XML controlling cleartext HTTP traffic, trusted CAs, debug overrides, and certificate pinning.",
    securityNote: "Avoid trusting user certificates outside <debug-overrides> and disable cleartextTrafficPermitted globally.",
    officialUrl: "https://developer.android.com/privacy-and-security/security-config",
    source: "offline-curated-reference",
  },
  {
    key: "usesCleartextTraffic",
    category: "network",
    title: "android:usesCleartextTraffic",
    summary: "Indicates whether the app intends to use unencrypted HTTP network traffic.",
    securityNote: "Defaults to false on API 28+ (Android 9+). Enabling allows plain-text HTTP vulnerable to interception/tampering.",
    officialUrl: "https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic",
    source: "offline-curated-reference",
  },
  {
    key: "targetSdkVersion",
    category: "sdk",
    title: "targetSdkVersion",
    summary: "Specifies the API level the app targets; governs Android runtime compatibility and security defaults.",
    securityNote: "Older targetSdkVersion values opt out of modern platform security hardenings (e.g., API 28 cleartext default, API 31 explicit exported rules).",
    officialUrl: "https://developer.android.com/guide/topics/manifest/uses-sdk-element#target",
    source: "offline-curated-reference",
  },
  {
    key: "webview-security",
    category: "security",
    title: "Secure WebView Configuration",
    summary: "Guidance for safely hosting web content with JavaScript, file access, and native bridges.",
    securityNote: "Disable unused file/universal access, restrict addJavascriptInterface exposure, and never leave WebView debugging enabled in release builds.",
    officialUrl: "https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges",
    source: "offline-curated-reference",
  },
];

export function searchAndroidDocs(query?: string): AndroidDocEntry[] {
  const q = (query ?? "").trim().toLowerCase();
  if (!q) return ANDROID_DOCS_CATALOG;
  return ANDROID_DOCS_CATALOG.filter(
    (d) =>
      d.key.toLowerCase().includes(q) ||
      d.title.toLowerCase().includes(q) ||
      d.summary.toLowerCase().includes(q) ||
      d.category.toLowerCase().includes(q) ||
      d.securityNote.toLowerCase().includes(q)
  );
}
