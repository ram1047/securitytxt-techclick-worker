const SERVICE_NAME = "securitytxt-techclick";
const VERSION = "1.1.0";
const BUILD = "starter-export-20260821";
const CANONICAL = "https://securitytxt.techclick.in/";
const MAX_SECURITY_TXT_BYTES = 40000;
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;
const HEALTH_PATHS = new Set(["/api/health", "/health", "/healthz"]);
const MANIFEST_PATHS = new Set(["/site.webmanifest", "/manifest.json"]);

const PUBLIC_ROUTES = [
  "GET /api/health",
  "GET /health",
  "GET /healthz",
  "POST /api/check",
  "POST /api/analyze",
  "POST /api/generate",
  "GET /api/sample",
  "GET /site.webmanifest",
  "GET /manifest.json"
];

const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'self'; script-src 'self' https://stats.techclick.in; style-src 'self'; img-src 'self' data:; connect-src 'self' https://stats.techclick.in; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "x-served-by": SERVICE_NAME
};

const SOURCE_LINKS = [
  {
    label: "RFC 9116 security.txt",
    url: "https://www.rfc-editor.org/info/rfc9116/",
    note: "defines the well-known location, required Expires field, Contact behavior, and stale-file risks"
  },
  {
    label: "CISA security.txt guidance",
    url: "https://www.cisa.gov/news-events/news/securitytxt-simple-file-big-value",
    note: "positions security.txt as machine-readable vulnerability-disclosure discovery"
  },
  {
    label: "CISA VDP template",
    url: "https://www.cisa.gov/vulnerability-disclosure-policy-template",
    note: "supports policy scope, authorization, reporting, and coordinated disclosure language"
  },
  {
    label: "CISA Secure by Design pledge",
    url: "https://www.cisa.gov/securebydesign/pledge",
    note: "references machine-readable vulnerability-disclosure policy discovery as customer evidence"
  }
];

const SAMPLE_SECURITY_TXT = [
  "Contact: mailto:security@example.com",
  "Contact: https://example.com/security-contact",
  "Policy: https://example.com/vulnerability-disclosure-policy",
  "Acknowledgments: https://example.com/security-acknowledgments",
  "Preferred-Languages: en, hi",
  "Canonical: https://example.com/.well-known/security.txt",
  "Expires: 2027-02-20T00:00:00Z"
].join("\n");

function withSecurity(headers = new Headers()) {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) headers.set(key, value);
  return headers;
}

function jsonResponse(data, status = 200, head = false) {
  return new Response(head ? null : JSON.stringify(data, null, 2), {
    status,
    headers: withSecurity(new Headers({
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }))
  });
}

function textResponse(text, status = 200, contentType = "text/plain; charset=utf-8", cache = "public, max-age=300") {
  return new Response(text, {
    status,
    headers: withSecurity(new Headers({
      "content-type": contentType,
      "cache-control": cache
    }))
  });
}

function withAssetHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) headers.set(key, value);
  if (!headers.has("cache-control")) headers.set("cache-control", "public, max-age=300");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function cleanDomain(input) {
  let domain = String(input || "").trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/\.$/, "");
  if (!DOMAIN_RE.test(domain)) throw new Error("Provide a valid public domain like example.com.");
  if (domain === "localhost" || domain.endsWith(".localhost") || domain.endsWith(".local") || domain.endsWith(".internal")) {
    throw new Error("Local or internal hostnames are not supported.");
  }
  return domain;
}

function finding(level, title, detail, fix) {
  return { level, title, detail, fix };
}

function parseSecurityText(text, sourceUrl = "") {
  const normalized = String(text || "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const fields = {};
  const findings = [];
  let parseableLines = 0;

  if (!normalized.trim()) {
    findings.push(finding("fail", "security.txt is empty", "No fields were found.", "Publish at least Contact and Expires."));
  }
  if (normalized.length > 32000) {
    findings.push(finding("warn", "File is larger than 32 KB", "RFC 9116 warns that very large or malformed files can be hostile to parsers.", "Keep security.txt short and move long policy text to the Policy URL."));
  }

  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const separator = line.indexOf(":");
    if (separator < 1) {
      findings.push(finding("warn", `Line ${index + 1} is not a field`, "Each field should use `Name: value` format.", "Move free-form text into a linked Policy page."));
      return;
    }
    const name = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    const key = name.toLowerCase();
    if (!fields[key]) fields[key] = [];
    fields[key].push({ name, value, line: index + 1 });
    parseableLines += 1;
    if (value.length > 2048) {
      findings.push(finding("warn", `${name} value is very long`, "RFC 9116 cautions that fields over 2048 characters may be malformed or hostile.", "Use concise URI values and put long text on a linked page."));
    }
  });

  addRequiredFieldFindings(fields, findings);
  addUriFindings(fields, findings);
  addDateFindings(fields, findings);
  addDuplicateFindings(fields, findings);
  addCanonicalFindings(fields, findings, sourceUrl);

  const score = scoreFindings(findings, fields);
  return {
    score,
    grade: grade(score),
    fields,
    findings,
    stats: {
      lines: lines.length,
      parseableLines,
      contacts: (fields.contact || []).length,
      policies: (fields.policy || []).length,
      hasCanonical: Boolean(fields.canonical),
      hasExpires: Boolean(fields.expires)
    },
    starter: buildStarterFromFields(fields)
  };
}

function addRequiredFieldFindings(fields, findings) {
  if (!fields.contact?.length) {
    findings.push(finding("fail", "Contact field missing", "Researchers need at least one reporting channel.", "Add `Contact: mailto:security@example.com` or a secure HTTPS contact form."));
  }
  if (!fields.expires?.length) {
    findings.push(finding("fail", "Expires field missing", "RFC 9116 requires exactly one Expires field.", "Add an RFC3339 timestamp less than one year in the future."));
  }
}

function addUriFindings(fields, findings) {
  const uriFields = ["contact", "policy", "acknowledgments", "hiring", "canonical"];
  for (const key of uriFields) {
    for (const entry of fields[key] || []) {
      if (key === "contact" && /^mailto:[^@\s]+@[^@\s]+\.[^@\s]+$/i.test(entry.value)) continue;
      if (key === "contact" && /^tel:\+?[0-9(). -]{7,}$/i.test(entry.value)) continue;
      if (!/^https:\/\//i.test(entry.value)) {
        findings.push(finding("fail", `${entry.name} should use HTTPS URI`, `Line ${entry.line} uses \`${entry.value}\` instead of HTTPS.`, "Use HTTPS for web URLs; use mailto only for Contact."));
      }
    }
  }
  for (const entry of fields.encryption || []) {
    const value = entry.value;
    if (/^https:\/\//i.test(value) || /^dns:/i.test(value) || /^openpgp4fpr:/i.test(value)) continue;
    findings.push(finding("warn", "Encryption field is not a recognized URI", "RFC 9116 expects a URI pointing to a key, not inline key material.", "Link to an HTTPS key, DNS OPENPGPKEY record, or OpenPGP fingerprint URI."));
  }
  for (const entry of fields["preferred-languages"] || []) {
    const languages = entry.value.split(",").map((item) => item.trim()).filter(Boolean);
    if (!languages.length) {
      findings.push(finding("fail", "Preferred-Languages is empty", "If this field appears, it must list at least one language tag.", "Use values such as `en` or `en, hi`."));
    }
    for (const language of languages) {
      if (!/^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$/i.test(language)) {
        findings.push(finding("warn", "Preferred-Languages tag looks invalid", `\`${language}\` does not look like a language tag.`, "Use simple BCP 47 language tags such as `en`, `hi`, or `en-US`."));
      }
    }
  }
}

function addDateFindings(fields, findings) {
  const entries = fields.expires || [];
  if (entries.length !== 1 && entries.length > 0) {
    findings.push(finding("fail", "Expires appears more than once", "RFC 9116 requires exactly one Expires field.", "Keep one current Expires value."));
  }
  if (!entries.length) return;
  const value = entries[0].value;
  const expires = Date.parse(value);
  if (!Number.isFinite(expires)) {
    findings.push(finding("fail", "Expires is not RFC3339 parseable", `\`${value}\` could not be parsed as a timestamp.`, "Use a value like `2027-02-20T00:00:00Z`."));
    return;
  }
  const now = Date.now();
  const oneYear = 366 * 24 * 60 * 60 * 1000;
  if (expires <= now) {
    findings.push(finding("fail", "security.txt has expired", "Researchers should not rely on stale contact data.", "Publish a renewed Expires date after confirming the reporting channels."));
  } else if (expires - now > oneYear) {
    findings.push(finding("warn", "Expires is more than one year out", "RFC 9116 recommends a date less than one year in the future.", "Use a renewal date within the next year."));
  } else if (expires - now < 30 * 24 * 60 * 60 * 1000) {
    findings.push(finding("warn", "security.txt expires soon", "A near-term expiry can make the file stale for researchers.", "Renew the file after confirming the reporting channels still work."));
  }
}

function addDuplicateFindings(fields, findings) {
  for (const key of ["expires", "canonical", "preferred-languages"]) {
    if ((fields[key] || []).length > 1) {
      findings.push(finding("fail", `${fields[key][0].name} appears more than once`, "This field must not appear more than once.", "Keep one value and remove duplicates."));
    }
  }
}

function addCanonicalFindings(fields, findings, sourceUrl) {
  const canonical = fields.canonical?.[0]?.value || "";
  if (!canonical) {
    findings.push(finding("warn", "Canonical field missing", "Canonical helps researchers detect tampering or redirects.", "Add the exact `https://domain/.well-known/security.txt` URL."));
    return;
  }
  if (!/^https:\/\/[^/]+\/\.well-known\/security\.txt$/i.test(canonical)) {
    findings.push(finding("warn", "Canonical is not the well-known URL", "Canonical should point to the exact well-known security.txt location.", "Use `https://example.com/.well-known/security.txt`."));
  }
  if (sourceUrl && canonical && canonical.toLowerCase() !== sourceUrl.toLowerCase()) {
    findings.push(finding("warn", "Canonical does not match fetched URL", `Canonical is \`${canonical}\`, but the fetched URL was \`${sourceUrl}\`.`, "Align Canonical with the served well-known URL."));
  }
}

function scoreFindings(findings, fields) {
  let score = 100;
  for (const item of findings) {
    score -= item.level === "fail" ? 16 : item.level === "warn" ? 6 : 2;
  }
  if (fields.policy?.length) score += 4;
  if (fields.canonical?.length) score += 3;
  if (fields.encryption?.length) score += 2;
  return Math.max(0, Math.min(100, score));
}

function grade(score) {
  if (score >= 90) return "Ready";
  if (score >= 75) return "Good with fixes";
  if (score >= 50) return "Needs work";
  return "Not ready";
}

function buildStarterFromFields(fields) {
  const contact = fields.contact?.[0]?.value || "mailto:security@example.com";
  const policy = fields.policy?.[0]?.value || "https://example.com/vulnerability-disclosure-policy";
  const canonical = fields.canonical?.[0]?.value || "https://example.com/.well-known/security.txt";
  const expires = fields.expires?.[0]?.value || futureDate();
  return [`Contact: ${contact}`, `Policy: ${policy}`, `Canonical: ${canonical}`, `Expires: ${expires}`].join("\n");
}

function futureDate() {
  const date = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000);
  date.setUTCHours(0, 0, 0, 0);
  return date.toISOString().replace(".000Z", "Z");
}

function buildSecurityText(input = {}) {
  const domain = cleanDomain(input.domain || "example.com");
  const email = String(input.email || `security@${domain}`).trim();
  const policy = String(input.policy || `https://${domain}/security-policy`).trim();
  const languages = String(input.languages || "en").trim();
  const expires = String(input.expires || futureDate()).trim();
  const lines = [
    `Contact: mailto:${email}`,
    `Policy: ${policy}`,
    `Canonical: https://${domain}/.well-known/security.txt`,
    `Preferred-Languages: ${languages}`,
    `Expires: ${expires}`
  ];
  const acknowledgments = String(input.acknowledgments || "").trim();
  if (acknowledgments) lines.splice(2, 0, `Acknowledgments: ${acknowledgments}`);
  return lines.join("\n");
}

async function readLimitedBody(body, maxBytes) {
  if (!body) return { text: "", truncated: false };
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      truncated = true;
      const allowed = Math.max(0, value.byteLength - (total - maxBytes));
      if (allowed > 0) chunks.push(value.slice(0, allowed));
      try {
        await reader.cancel();
      } catch {
        // Ignore cancellation errors after limit is reached.
      }
      break;
    }
    chunks.push(value);
  }
  return { text: new TextDecoder().decode(concatUint8(chunks)), truncated };
}

function concatUint8(chunks) {
  const length = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

async function fetchSecurityTxt(domain) {
  const primaryUrl = `https://${domain}/.well-known/security.txt`;
  const legacyUrl = `https://${domain}/security.txt`;
  const attempts = [];
  for (const url of [primaryUrl, legacyUrl]) {
    try {
      const response = await fetch(url, {
        headers: {
          "accept": "text/plain, text/*;q=0.9, */*;q=0.1",
          "user-agent": "Techclick-securitytxt-checker/1.0"
        },
        cf: { cacheTtl: 120, cacheEverything: false }
      });
      const contentType = response.headers.get("content-type") || "";
      const { text, truncated } = response.ok ? await readLimitedBody(response.body, MAX_SECURITY_TXT_BYTES) : { text: "", truncated: false };
      attempts.push({ url, ok: response.ok, status: response.status, contentType, truncated, text });
      if (response.ok && text.trim()) break;
    } catch (error) {
      attempts.push({ url, ok: false, status: 0, contentType: "", truncated: false, text: "", error: error.message });
    }
  }
  return attempts;
}

async function checkDomain(input) {
  const domain = cleanDomain(input);
  const attempts = await fetchSecurityTxt(domain);
  const selected = attempts.find((attempt) => attempt.ok && attempt.text.trim()) || attempts[0];
  if (!selected?.ok || !selected.text.trim()) {
    return {
      domain,
      ok: false,
      score: 0,
      grade: "Missing",
      fetch: attempts.map(withoutText),
      analysis: {
        findings: [
          finding("fail", "security.txt not found", "The checker did not find a readable file at the well-known or legacy path.", "Publish `https://<domain>/.well-known/security.txt` with Contact and Expires.")
        ],
        fields: {},
        stats: { lines: 0, parseableLines: 0, contacts: 0, policies: 0, hasCanonical: false, hasExpires: false },
        starter: buildSecurityText({ domain })
      },
      sources: SOURCE_LINKS
    };
  }
  if (!isSecurityTxtLike(selected.text, selected.contentType)) {
    const starter = buildSecurityText({ domain });
    const findings = [
      finding("fail", "Response is not a security.txt file", "The URL returned content, but it does not look like RFC 9116 field data.", "Serve a short `text/plain; charset=utf-8` file from `/.well-known/security.txt`."),
      finding("fail", "Contact field missing", "Researchers need at least one reporting channel.", "Add `Contact: mailto:security@example.com` or a secure HTTPS contact form."),
      finding("fail", "Expires field missing", "RFC 9116 requires exactly one Expires field.", "Add an RFC3339 timestamp less than one year in the future.")
    ];
    if (!/^text\/plain/i.test(selected.contentType)) {
      findings.unshift(finding("warn", "Content-Type is not text/plain", `The response used \`${selected.contentType || "missing"}\`.`, "Serve the file as `text/plain; charset=utf-8`."));
    }
    return {
      domain,
      ok: false,
      score: scoreFindings(findings, {}),
      grade: "Not ready",
      fetch: attempts.map(withoutText),
      analysis: {
        score: scoreFindings(findings, {}),
        grade: "Not ready",
        fields: {},
        findings,
        stats: { lines: 0, parseableLines: 0, contacts: 0, policies: 0, hasCanonical: false, hasExpires: false },
        starter
      },
      sources: SOURCE_LINKS
    };
  }
  const analysis = parseSecurityText(selected.text, selected.url);
  if (selected.url === `https://${domain}/security.txt`) {
    analysis.findings.push(finding("warn", "Only legacy path responded", "RFC 9116 uses the `/.well-known/security.txt` path.", "Serve the same file from `/.well-known/security.txt`; keep `/security.txt` as a redirect or compatibility copy."));
    analysis.score = scoreFindings(analysis.findings, analysis.fields);
    analysis.grade = grade(analysis.score);
  }
  if (!/^text\/plain/i.test(selected.contentType)) {
    analysis.findings.push(finding("warn", "Content-Type is not text/plain", `The response used \`${selected.contentType || "missing"}\`.`, "Serve the file as `text/plain; charset=utf-8`."));
    analysis.score = scoreFindings(analysis.findings, analysis.fields);
    analysis.grade = grade(analysis.score);
  }
  if (selected.truncated) {
    analysis.findings.push(finding("warn", "Response was truncated for safety", `Only the first ${MAX_SECURITY_TXT_BYTES} bytes were analyzed.`, "Keep security.txt under 32 KB and link longer policy detail."));
    analysis.score = scoreFindings(analysis.findings, analysis.fields);
    analysis.grade = grade(analysis.score);
  }
  return {
    domain,
    ok: true,
    score: analysis.score,
    grade: analysis.grade,
    fetch: attempts.map(withoutText),
    analysis,
    sources: SOURCE_LINKS
  };
}

function isSecurityTxtLike(text, contentType) {
  if (/^text\/html/i.test(contentType || "")) return false;
  const normalized = String(text || "").trim();
  if (/^<!doctype html/i.test(normalized) || /^<html[\s>]/i.test(normalized)) return false;
  return /^(?:\s*#.*\n)*\s*[A-Za-z-]+:\s*.+/m.test(normalized);
}

function withoutText(attempt) {
  const { text, ...rest } = attempt;
  return rest;
}

async function readJson(request, maxChars = 80000) {
  const text = (await request.text()).slice(0, maxChars);
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { text };
  }
}

async function handleApi(request, pathname) {
  const method = request.method.toUpperCase();
  if (HEALTH_PATHS.has(pathname)) {
    return jsonResponse({
      ok: true,
      service: SERVICE_NAME,
      version: VERSION,
      build: BUILD,
      canonical: CANONICAL,
      routes: PUBLIC_ROUTES,
      discovery: ["/robots.txt", "/sitemap.xml", "/site.webmanifest", "/manifest.json"],
      limits: { maxSecurityTxtBytes: MAX_SECURITY_TXT_BYTES },
      sources: SOURCE_LINKS,
      time: new Date().toISOString()
    }, 200, method === "HEAD");
  }
  if (MANIFEST_PATHS.has(pathname)) {
    return null;
  }
  if (pathname === "/api/sample" && method === "GET") {
    return jsonResponse({
      domain: "example.com",
      securityTxt: SAMPLE_SECURITY_TXT,
      analysis: parseSecurityText(SAMPLE_SECURITY_TXT, "https://example.com/.well-known/security.txt"),
      generated: buildSecurityText({ domain: "example.com", email: "security@example.com" }),
      sources: SOURCE_LINKS
    });
  }
  if (pathname === "/api/check" && method === "POST") {
    const body = await readJson(request, 2000);
    try {
      return jsonResponse(await checkDomain(body.domain || body.url || body.text));
    } catch (error) {
      return jsonResponse({ ok: false, error: error.message, sources: SOURCE_LINKS }, 400);
    }
  }
  if (pathname === "/api/analyze" && method === "POST") {
    const body = await readJson(request);
    const text = String(body.securityTxt || body.text || "").slice(0, MAX_SECURITY_TXT_BYTES);
    return jsonResponse({
      ok: true,
      analysis: parseSecurityText(text, body.sourceUrl || ""),
      sources: SOURCE_LINKS
    });
  }
  if (pathname === "/api/generate" && method === "POST") {
    const body = await readJson(request, 4000);
    try {
      const securityTxt = buildSecurityText(body);
      return jsonResponse({
        ok: true,
        securityTxt,
        analysis: parseSecurityText(securityTxt, `https://${cleanDomain(body.domain || "example.com")}/.well-known/security.txt`),
        sources: SOURCE_LINKS
      });
    } catch (error) {
      return jsonResponse({ ok: false, error: error.message, sources: SOURCE_LINKS }, 400);
    }
  }
  if (pathname.startsWith("/api/")) {
    return new Response(JSON.stringify({ ok: false, error: "Not found", routes: PUBLIC_ROUTES }, null, 2), {
      status: 404,
      headers: withSecurity(new Headers({
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex, follow"
      }))
    });
  }
  return null;
}

function canonicalRedirect(url) {
  const host = url.hostname.toLowerCase();
  const isProdHost = host === "securitytxt.techclick.in" || host === "www.securitytxt.techclick.in";
  const isIndexAlias = url.pathname === "/index.html" || url.pathname === "/index.htm";
  if ((isProdHost && (url.protocol === "http:" || host === "www.securitytxt.techclick.in")) || isIndexAlias) {
    const targetPath = isIndexAlias ? "/" : url.pathname;
    const target = `${isProdHost ? "https://securitytxt.techclick.in" : url.origin}${targetPath}${url.search}`;
    return new Response(null, {
      status: 301,
      headers: withSecurity(new Headers({
        "location": target,
        "cache-control": "public, max-age=86400"
      }))
    });
  }
  return null;
}

function notFoundHtml(head = false) {
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>404 Not Found | Techclick security.txt Checker</title>
    <meta name="robots" content="noindex, follow">
    <link rel="stylesheet" href="/style.css">
  </head>
  <body>
    <main class="hero">
      <div class="hero-copy">
        <p class="eyebrow">404 Not Found</p>
        <h1>Page not found</h1>
        <p class="intro">The page you requested does not exist on securitytxt.techclick.in.</p>
        <p><a class="primary-link" href="/">Return to security.txt Checker</a></p>
      </div>
    </main>
  </body>
</html>`;
  return new Response(head ? null : html, {
    status: 404,
    headers: withSecurity(new Headers({
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-robots-tag": "noindex, follow"
    }))
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const redirect = canonicalRedirect(url);
    if (redirect) return redirect;
    const apiResponse = await handleApi(request, url.pathname);
    if (apiResponse) return apiResponse;
    if (request.method === "HEAD" && HEALTH_PATHS.has(url.pathname)) return jsonResponse({ ok: true }, 200, true);
    if (request.method !== "GET" && request.method !== "HEAD") {
      return textResponse("Method not allowed", 405, "text/plain; charset=utf-8", "no-store");
    }
    const response = await env.ASSETS.fetch(request);
    if (response.status !== 404) return withAssetHeaders(response);
    return notFoundHtml(request.method === "HEAD");
  }
};

export { buildSecurityText, checkDomain, cleanDomain, isSecurityTxtLike, parseSecurityText, SOURCE_LINKS };
