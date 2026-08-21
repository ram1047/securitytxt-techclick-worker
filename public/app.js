const form = document.querySelector("#domainForm");
const domainInput = document.querySelector("#domainInput");
const domainStatus = document.querySelector("#domainStatus");
const score = document.querySelector("#score");
const grade = document.querySelector("#grade");
const stats = document.querySelector("#stats");
const findings = document.querySelector("#findings");
const starterOutput = document.querySelector("#starterOutput");
const pasteInput = document.querySelector("#pasteInput");
const pasteStatus = document.querySelector("#pasteStatus");
const copyReportBtn = document.querySelector("#copyReportBtn");
const exportJsonBtn = document.querySelector("#exportJsonBtn");
const copyStarterBtn = document.querySelector("#copyStarterBtn");
const downloadStarterBtn = document.querySelector("#downloadStarterBtn");
const generatorForm = document.querySelector("#generatorForm");

let lastResult = null;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  domainStatus.textContent = "Checking...";
  setBusy(true);
  try {
    const result = await postJson("/api/check", { domain: domainInput.value });
    renderResult(result);
    domainStatus.textContent = result.ok ? "Checked" : "Missing or blocked";
  } catch (error) {
    domainStatus.textContent = error.message;
  } finally {
    setBusy(false);
  }
});

document.querySelector("#sampleBtn").addEventListener("click", async () => {
  const sample = await fetch("/api/sample").then((response) => response.json());
  domainInput.value = sample.domain;
  pasteInput.value = sample.securityTxt;
  renderResult({ ok: true, domain: sample.domain, score: sample.analysis.score, grade: sample.analysis.grade, analysis: sample.analysis });
});

document.querySelector("#analyzeSampleBtn").addEventListener("click", async () => {
  const sample = await fetch("/api/sample").then((response) => response.json());
  pasteInput.value = sample.securityTxt;
  renderResult({ ok: true, domain: "paste", score: sample.analysis.score, grade: sample.analysis.grade, analysis: sample.analysis });
});

document.querySelector("#analyzeBtn").addEventListener("click", async () => {
  pasteStatus.textContent = "Analyzing...";
  try {
    const result = await postJson("/api/analyze", { text: pasteInput.value });
    renderResult({ ok: true, domain: "paste", score: result.analysis.score, grade: result.analysis.grade, analysis: result.analysis });
    pasteStatus.textContent = "Analyzed";
  } catch (error) {
    pasteStatus.textContent = error.message;
  }
});

generatorForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = {
    domain: document.querySelector("#genDomain").value,
    email: document.querySelector("#genEmail").value,
    policy: document.querySelector("#genPolicy").value,
    languages: document.querySelector("#genLanguages").value
  };
  const result = await postJson("/api/generate", payload);
  pasteInput.value = result.securityTxt;
  renderResult({ ok: true, domain: payload.domain, score: result.analysis.score, grade: result.analysis.grade, analysis: result.analysis });
});

copyReportBtn.addEventListener("click", async () => {
  if (!lastResult) return;
  await navigator.clipboard.writeText(markdownReport(lastResult));
  copyReportBtn.textContent = "Copied";
  window.setTimeout(() => { copyReportBtn.textContent = "Copy report"; }, 1600);
});

exportJsonBtn.addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `techclick-securitytxt-${Date.now()}.json`;
  link.click();
  URL.revokeObjectURL(link.href);
});

copyStarterBtn.addEventListener("click", async () => {
  if (!lastResult) return;
  const starter = starterText(lastResult);
  if (!starter) return;
  await navigator.clipboard.writeText(starter);
  copyStarterBtn.textContent = "Copied";
  window.setTimeout(() => { copyStarterBtn.textContent = "Copy starter"; }, 1600);
});

downloadStarterBtn.addEventListener("click", () => {
  if (!lastResult) return;
  const starter = starterText(lastResult);
  if (!starter) return;
  const blob = new Blob([`${starter.trim()}\n`], { type: "text/plain;charset=utf-8" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filenameForStarter(lastResult);
  link.click();
  URL.revokeObjectURL(link.href);
});

async function postJson(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}

function renderResult(result) {
  lastResult = result;
  const analysis = result.analysis || {};
  score.textContent = String(result.score ?? analysis.score ?? "--");
  grade.textContent = result.grade || analysis.grade || "Checked";
  const resultStats = analysis.stats || {};
  stats.innerHTML = [
    ["Lines", resultStats.lines ?? 0],
    ["Fields", resultStats.parseableLines ?? 0],
    ["Contacts", resultStats.contacts ?? 0],
    ["Policy", resultStats.policies ?? 0]
  ].map(([label, value]) => `<span><b>${value}</b>${label}</span>`).join("");
  const items = analysis.findings || [];
  findings.classList.toggle("muted", items.length === 0);
  findings.innerHTML = items.length ? items.map(renderFinding).join("") : "<p>No findings. Keep renewal and policy ownership reviewed.</p>";
  starterOutput.textContent = analysis.starter || result.securityTxt || "";
  copyReportBtn.disabled = false;
  exportJsonBtn.disabled = false;
  copyStarterBtn.disabled = !starterText(result);
  downloadStarterBtn.disabled = !starterText(result);
}

function renderFinding(item) {
  return `<div class="finding ${item.level}">
    <strong>${escapeHtml(item.title)}</strong>
    <p>${escapeHtml(item.detail)}</p>
    <small>${escapeHtml(item.fix)}</small>
  </div>`;
}

function markdownReport(result) {
  const analysis = result.analysis || {};
  const rows = (analysis.findings || []).map((item) => `- ${item.level.toUpperCase()}: ${item.title} - ${item.fix}`).join("\n");
  const starter = starterText(result);
  return [
    `# Techclick security.txt report`,
    ``,
    `Target: ${result.domain || "paste"}`,
    `Score: ${result.score ?? analysis.score ?? "n/a"} (${result.grade || analysis.grade || "checked"})`,
    ``,
    rows || "- No findings.",
    ``,
    `Starter output:`,
    "```",
    starter || "",
    "```"
  ].join("\n");
}

function setBusy(value) {
  form.querySelector("button").disabled = value;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
}

function starterText(result) {
  return String(result?.analysis?.starter || result?.securityTxt || "").trim();
}

function filenameForStarter(result) {
  const target = String(result?.domain || "starter").toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");
  const prefix = target && target !== "paste" ? target : "techclick-starter";
  return `${prefix}-security.txt`;
}
