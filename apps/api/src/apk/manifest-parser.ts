import type { AxmlElement } from "./axml-parser.js";
import { getAttr } from "./axml-parser.js";
import { resolveResourceRef, type ArscIndex } from "./arsc-parser.js";
import type {
  ApkComponentInfo,
  ApkComponentKind,
  ApkIntentFilter,
  ApkPermissionInfo,
} from "./types.js";

const DANGEROUS_PERMISSIONS: Record<string, string> = {
  "android.permission.READ_CALENDAR": "Read calendar events and confidential details",
  "android.permission.WRITE_CALENDAR": "Add or modify calendar events",
  "android.permission.CAMERA": "Access device camera hardware",
  "android.permission.READ_CONTACTS": "Read user contacts database",
  "android.permission.WRITE_CONTACTS": "Modify user contacts database",
  "android.permission.GET_ACCOUNTS": "List accounts configured on device",
  "android.permission.ACCESS_FINE_LOCATION": "Access precise GPS location",
  "android.permission.ACCESS_COARSE_LOCATION": "Access approximate network location",
  "android.permission.ACCESS_BACKGROUND_LOCATION": "Track location while app is in background",
  "android.permission.RECORD_AUDIO": "Record audio from microphone",
  "android.permission.READ_PHONE_STATE": "Read phone status, carrier, and identifiers",
  "android.permission.READ_PHONE_NUMBERS": "Read device phone numbers",
  "android.permission.CALL_PHONE": "Initiate phone calls without user prompt",
  "android.permission.READ_CALL_LOG": "Read call history logs",
  "android.permission.SEND_SMS": "Send SMS messages (potential billing/phishing risk)",
  "android.permission.RECEIVE_SMS": "Intercept incoming SMS messages",
  "android.permission.READ_SMS": "Read stored SMS messages (OTP exposure risk)",
  "android.permission.READ_EXTERNAL_STORAGE": "Read files from shared external storage",
  "android.permission.WRITE_EXTERNAL_STORAGE": "Write files to shared external storage",
  "android.permission.MANAGE_EXTERNAL_STORAGE": "Broad access to all files on shared storage",
  "android.permission.REQUEST_INSTALL_PACKAGES": "Prompt user to install arbitrary APKs",
  "android.permission.SYSTEM_ALERT_WINDOW": "Draw overlays over other applications",
  "android.permission.BIND_ACCESSIBILITY_SERVICE": "High-privilege accessibility control",
  "android.permission.POST_NOTIFICATIONS": "Display user notifications (Android 13+)",
  "android.permission.BLUETOOTH_CONNECT": "Connect to paired Bluetooth devices",
  "android.permission.BLUETOOTH_SCAN": "Scan for nearby Bluetooth devices",
};

const NORMAL_PERMISSIONS: Record<string, string> = {
  "android.permission.INTERNET": "Open network sockets",
  "android.permission.ACCESS_NETWORK_STATE": "Query network connectivity state",
  "android.permission.ACCESS_WIFI_STATE": "Query Wi-Fi connection information",
  "android.permission.WAKE_LOCK": "Prevent device from sleeping",
  "android.permission.VIBRATE": "Control device vibration",
  "android.permission.RECEIVE_BOOT_COMPLETED": "Run after device boot completes",
  "android.permission.FOREGROUND_SERVICE": "Run foreground services with notification",
};

export interface ParsedManifest {
  packageName: string | null;
  versionName: string | null;
  versionCode: number | null;
  compileSdkVersion: number | null;
  platformBuildVersionName: string | null;
  minSdkVersion: number | null;
  targetSdkVersion: number | null;
  maxSdkVersion: number | null;
  label: string | null;
  labelRaw: string | null;
  iconRef: string | null;
  roundIconRef: string | null;
  debuggable: boolean | null;
  allowBackup: boolean | null;
  usesCleartextTraffic: boolean | null;
  testOnly: boolean | null;
  extractNativeLibs: boolean | null;
  networkSecurityConfigRef: string | null;
  permissions: ApkPermissionInfo[];
  activities: ApkComponentInfo[];
  activityAliases: ApkComponentInfo[];
  services: ApkComponentInfo[];
  receivers: ApkComponentInfo[];
  providers: ApkComponentInfo[];
}

function asInt(el: AxmlElement, attrName: string): number | null {
  const a = getAttr(el, attrName);
  if (!a) return null;
  if (typeof a.rawValue === "number" && Number.isFinite(a.rawValue)) return Math.trunc(a.rawValue);
  const parsed = Number.parseInt(a.stringValue, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

function asBool(el: AxmlElement, attrName: string): boolean | null {
  const a = getAttr(el, attrName);
  if (!a) return null;
  if (typeof a.rawValue === "boolean") return a.rawValue;
  if (a.stringValue === "true") return true;
  if (a.stringValue === "false") return false;
  return null;
}

function asString(el: AxmlElement, attrName: string): string | null {
  const a = getAttr(el, attrName);
  if (!a) return null;
  const v = a.stringValue.trim();
  return v.length > 0 ? v : null;
}

function qualifyComponentName(name: string | null, pkg: string | null): string {
  if (!name) return "(unnamed)";
  if (!pkg) return name;
  if (name.startsWith(".")) return `${pkg}${name}`;
  if (!name.includes(".")) return `${pkg}.${name}`;
  return name;
}

function extractIntentFilters(el: AxmlElement): ApkIntentFilter[] {
  const filters: ApkIntentFilter[] = [];
  for (const child of el.children) {
    if (child.tag !== "intent-filter") continue;
    const actions: string[] = [];
    const categories: string[] = [];
    const dataSchemes: string[] = [];
    const dataHosts: string[] = [];
    const dataMimeTypes: string[] = [];

    for (const sub of child.children) {
      if (sub.tag === "action") {
        const n = asString(sub, "name");
        if (n) actions.push(n);
      } else if (sub.tag === "category") {
        const n = asString(sub, "name");
        if (n) categories.push(n);
      } else if (sub.tag === "data") {
        const scheme = asString(sub, "scheme");
        const host = asString(sub, "host");
        const mime = asString(sub, "mimeType");
        if (scheme) dataSchemes.push(scheme);
        if (host) dataHosts.push(host);
        if (mime) dataMimeTypes.push(mime);
      }
    }
    filters.push({ actions, categories, dataSchemes, dataHosts, dataMimeTypes });
  }
  return filters;
}

function parseComponent(
  el: AxmlElement,
  kind: ApkComponentKind,
  pkg: string | null,
  targetSdk: number | null
): ApkComponentInfo {
  const rawName = asString(el, "name");
  const name = qualifyComponentName(rawName, pkg);
  const explicitExported = asBool(el, "exported");
  const enabled = asBool(el, "enabled") ?? true;
  const permission = asString(el, "permission");
  const targetActivity = kind === "activity-alias" ? qualifyComponentName(asString(el, "targetActivity"), pkg) : null;
  const authorities = kind === "provider" ? asString(el, "authorities") : null;
  const launchMode = kind === "activity" ? asString(el, "launchMode") : null;
  const intentFilters = extractIntentFilters(el);

  let exported: boolean | null = explicitExported;
  let exportedSource: ApkComponentInfo["exportedSource"] = "explicit";
  if (explicitExported === null) {
    if (kind === "provider") {
      exported = targetSdk !== null && targetSdk <= 16 ? true : false;
      exportedSource = "inferred-default";
    } else if (intentFilters.length > 0) {
      // Pre-Android 12 apps defaulted components with intent-filters to exported=true
      exported = true;
      exportedSource = "inferred-intent-filter";
    } else {
      exported = false;
      exportedSource = "inferred-default";
    }
  }

  const securityFlags: string[] = [];
  const isLauncher = intentFilters.some(
    (f) => f.actions.includes("android.intent.action.MAIN") && f.categories.includes("android.intent.category.LAUNCHER")
  );
  if (exported && !permission && !isLauncher) {
    securityFlags.push("exported-no-permission");
  }
  if (intentFilters.some((f) => f.dataSchemes.length > 0)) {
    securityFlags.push("has-deep-link-scheme");
  }
  if (kind === "provider" && exported) {
    securityFlags.push("exported-content-provider");
  }

  return {
    kind,
    name,
    exported,
    exportedSource,
    enabled,
    permission,
    targetActivity,
    authorities,
    launchMode,
    intentFilters,
    securityFlags,
  };
}

export function extractManifestMetadata(root: AxmlElement | null, arsc: ArscIndex | null): ParsedManifest {
  const empty: ParsedManifest = {
    packageName: null,
    versionName: null,
    versionCode: null,
    compileSdkVersion: null,
    platformBuildVersionName: null,
    minSdkVersion: null,
    targetSdkVersion: null,
    maxSdkVersion: null,
    label: null,
    labelRaw: null,
    iconRef: null,
    roundIconRef: null,
    debuggable: null,
    allowBackup: null,
    usesCleartextTraffic: null,
    testOnly: null,
    extractNativeLibs: null,
    networkSecurityConfigRef: null,
    permissions: [],
    activities: [],
    activityAliases: [],
    services: [],
    receivers: [],
    providers: [],
  };

  if (!root || root.tag !== "manifest") return empty;

  const packageName = asString(root, "package");
  const versionName = asString(root, "versionName");
  const versionCode = asInt(root, "versionCode");
  const compileSdkVersion = asInt(root, "compileSdkVersion");
  const platformBuildVersionName = asString(root, "platformBuildVersionName");

  let minSdkVersion: number | null = null;
  let targetSdkVersion: number | null = null;
  let maxSdkVersion: number | null = null;
  const permissions: ApkPermissionInfo[] = [];

  for (const child of root.children) {
    if (child.tag === "uses-sdk") {
      minSdkVersion = asInt(child, "minSdkVersion");
      targetSdkVersion = asInt(child, "targetSdkVersion");
      maxSdkVersion = asInt(child, "maxSdkVersion");
    } else if (
      child.tag === "uses-permission" ||
      child.tag === "uses-permission-sdk-23" ||
      child.tag === "permission"
    ) {
      const name = asString(child, "name");
      if (!name) continue;
      const isDangerous = name in DANGEROUS_PERMISSIONS;
      const isNormal = name in NORMAL_PERMISSIONS;
      const protLevel = asString(child, "protectionLevel");
      permissions.push({
        name,
        declarationTag: child.tag,
        maxSdkVersion: asInt(child, "maxSdkVersion"),
        protectionLevel: protLevel,
        riskLevel: isDangerous
          ? "dangerous"
          : protLevel?.includes("signature")
            ? "signature"
            : isNormal
              ? "normal"
              : "unknown",
        description:
          DANGEROUS_PERMISSIONS[name] ??
          NORMAL_PERMISSIONS[name] ??
          (child.tag === "permission" ? "Custom permission declared by this app" : "Non-standard or SDK permission"),
      });
    }
  }

  const appEl = root.children.find((c) => c.tag === "application");
  const labelRaw = appEl ? asString(appEl, "label") : null;
  const label = resolveResourceRef(labelRaw, arsc, "string");
  const iconRaw = appEl ? asString(appEl, "icon") : null;
  const roundIconRaw = appEl ? asString(appEl, "roundIcon") : null;
  const iconRef = resolveResourceRef(iconRaw, arsc, "file");
  const roundIconRef = resolveResourceRef(roundIconRaw, arsc, "file");
  const nscRaw = appEl ? asString(appEl, "networkSecurityConfig") : null;
  const networkSecurityConfigRef = resolveResourceRef(nscRaw, arsc, "file");

  const activities: ApkComponentInfo[] = [];
  const activityAliases: ApkComponentInfo[] = [];
  const services: ApkComponentInfo[] = [];
  const receivers: ApkComponentInfo[] = [];
  const providers: ApkComponentInfo[] = [];

  if (appEl) {
    for (const child of appEl.children) {
      if (child.tag === "activity") activities.push(parseComponent(child, "activity", packageName, targetSdkVersion));
      else if (child.tag === "activity-alias") activityAliases.push(parseComponent(child, "activity-alias", packageName, targetSdkVersion));
      else if (child.tag === "service") services.push(parseComponent(child, "service", packageName, targetSdkVersion));
      else if (child.tag === "receiver") receivers.push(parseComponent(child, "receiver", packageName, targetSdkVersion));
      else if (child.tag === "provider") providers.push(parseComponent(child, "provider", packageName, targetSdkVersion));
    }
  }

  return {
    packageName,
    versionName,
    versionCode,
    compileSdkVersion,
    platformBuildVersionName,
    minSdkVersion,
    targetSdkVersion,
    maxSdkVersion,
    label,
    labelRaw,
    iconRef,
    roundIconRef,
    debuggable: appEl ? asBool(appEl, "debuggable") : null,
    allowBackup: appEl ? asBool(appEl, "allowBackup") : null,
    usesCleartextTraffic: appEl ? asBool(appEl, "usesCleartextTraffic") : null,
    testOnly: appEl ? asBool(appEl, "testOnly") : null,
    extractNativeLibs: appEl ? asBool(appEl, "extractNativeLibs") : null,
    networkSecurityConfigRef,
    permissions,
    activities,
    activityAliases,
    services,
    receivers,
    providers,
  };
}
