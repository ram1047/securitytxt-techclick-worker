import assert from "node:assert/strict";
import test from "node:test";
import { buildSecurityText, cleanDomain, isSecurityTxtLike, parseSecurityText } from "../src/index.js";

test("cleanDomain accepts public domains and strips URL paths", () => {
  assert.equal(cleanDomain("https://Example.COM/.well-known/security.txt"), "example.com");
});

test("cleanDomain rejects internal hostnames", () => {
  assert.throws(() => cleanDomain("localhost"), /valid public domain|Local/);
  assert.throws(() => cleanDomain("service.internal"), /Local/);
});

test("parseSecurityText scores valid starter file as ready", () => {
  const text = [
    "Contact: mailto:security@example.com",
    "Policy: https://example.com/vdp",
    "Canonical: https://example.com/.well-known/security.txt",
    "Preferred-Languages: en, hi",
    "Expires: 2027-02-20T00:00:00Z"
  ].join("\n");
  const result = parseSecurityText(text, "https://example.com/.well-known/security.txt");
  assert.equal(result.grade, "Ready");
  assert.equal(result.fields.contact[0].value, "mailto:security@example.com");
});

test("parseSecurityText flags missing required fields", () => {
  const result = parseSecurityText("Policy: http://example.com/vdp");
  assert.ok(result.score < 75);
  assert.ok(result.findings.some((item) => item.title === "Contact field missing"));
  assert.ok(result.findings.some((item) => item.title === "Expires field missing"));
});

test("buildSecurityText creates canonical well-known URL", () => {
  const text = buildSecurityText({
    domain: "techclick.in",
    email: "support@techclick.in",
    policy: "https://techclick.in/security-policy",
    languages: "en"
  });
  assert.match(text, /Canonical: https:\/\/techclick\.in\/\.well-known\/security\.txt/);
  assert.match(text, /Contact: mailto:support@techclick\.in/);
});

test("isSecurityTxtLike rejects HTML interstitials", () => {
  assert.equal(isSecurityTxtLike("<!doctype html><html><form action='https://access.example'>", "text/html"), false);
  assert.equal(isSecurityTxtLike("Contact: mailto:security@example.com\nExpires: 2027-02-20T00:00:00Z", "text/plain"), true);
});
