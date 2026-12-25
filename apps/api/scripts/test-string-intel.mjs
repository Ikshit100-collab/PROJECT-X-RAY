import assert from "node:assert/strict";
import { classifyStringRecord } from "../dist/intel/string-intel-engine.js";

const cases = [
  ["https://api.acme.example/v1/users", "url"],
  ["api.acme.example", "domain"],
  ["192.168.10.45", "ip"],
  ["security@acme.example", "email"],
  ["C:\\Windows\\System32\\kernel32.dll", "file-path"],
  ["/api/v2/orders/checkout", "api-endpoint"],
  ["com.example.xray.main", "package-name"],
  ["API_BASE_URL=https://internal.local", "url"],
  ["MAX_RETRY_COUNT=5", "config-key"],
  ["CN=Project X-Ray Test CA, O=Lab", "certificate-meta"],
  ["SELECT id, token FROM users WHERE active = 1", "database-ref"],
  ['{"feature":"xray","enabled":true}', "embedded-json"],
  ['<?xml version="1.0" encoding="utf-8"?>', "xml-resource"],
  ["@string/app_name", "android-res-id"],
  ["AKIA9K7M2P4Q8R1S3T5U", "sensitive-value"],
  ["hello world plain constant", "text-constant"],
];

for (const [input, expected] of cases) {
  const res = classifyStringRecord(input);
  assert.equal(res.category, expected, `Expected '${input}' -> ${expected}, got ${res.category}`);
  if (expected === "sensitive-value") {
    assert.equal(res.masked, true);
    assert.ok(res.displayValue.includes("••••"));
  }
}

// Placeholder must NOT trigger sensitive-value
const placeholder = classifyStringRecord("YOUR_API_KEY_AKIA0000000000000000");
assert.notEqual(placeholder.category, "sensitive-value");

console.log(`PASS: All ${cases.length} string intelligence categories + placeholder anti-FP verified!`);
