// integration-hash WebAssembly demo (no build step, no dependencies).
// Requires `wasm-pack build --release --target web` (creates ../pkg/).
import init, { algorithms, hash } from "../pkg/integration_hash.js";

const $ = (sel) => document.querySelector(sel);
const MAX_XOF_LEN = 65536;
const MODERN = ["sha256", "sha3-256", "blake3"];

await init();
const ALGOS = JSON.parse(algorithms());
const BY_NAME = new Map(ALGOS.map((a) => [a.name, a]));

// ---------------------------------------------------------------- worker jobs

class Cancelled extends Error {}

let worker = null;
let nextId = 1;
let pending = null; // { id, resolve, reject, onProgress }

function ensureWorker() {
  if (worker) return worker;
  worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  worker.onmessage = ({ data: msg }) => {
    if (!pending || msg.id !== pending.id) return; // stale reply from a cancelled job
    if (msg.type === "progress") return pending.onProgress?.(msg.bytes);
    const job = pending;
    pending = null;
    if (msg.type === "done") job.resolve({ result: msg.result, elapsedMs: msg.elapsedMs });
    else job.reject(new Error(msg.message));
  };
  worker.onerror = (e) => {
    e.preventDefault();
    const job = pending;
    pending = null;
    worker?.terminate();
    worker = null;
    job?.reject(new Error(e.message || "워커를 시작할 수 없습니다"));
  };
  return worker;
}

/** Hashes a Blob (streamed) or Uint8Array in the worker. Only one job runs at a time. */
function runJob({ source, algos, xofLen, onProgress }) {
  cancelJob();
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending = { id, resolve, reject, onProgress };
    ensureWorker().postMessage({ id, algos: algos.join(","), xofLen, source });
  });
}

function cancelJob() {
  if (!pending) return;
  const job = pending;
  pending = null;
  worker.terminate(); // stops a long-running hash immediately
  worker = null;
  job.reject(new Cancelled("취소됨"));
}

// ---------------------------------------------------------------- helpers

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(v < 10 ? 2 : 1)} ${units[i]}`;
}

function fmtRate(bytes, ms) {
  return ms > 0 ? `${fmtBytes((bytes * 1000) / ms)}/s` : "—";
}

function outputHexLen(name, xofLen) {
  const a = BY_NAME.get(name);
  return (a.xof && xofLen ? xofLen : a.bits / 8) * 2;
}

/** Same rules as the CLI's --verify: non-empty, even-length hex. */
function normalizeExpected(raw) {
  const v = raw.replace(/\s+/g, "").toLowerCase();
  if (!v) return { empty: true };
  if (!/^[0-9a-f]+$/.test(v) || v.length % 2) return { error: "16진수 형식이 아닙니다 (0-9, a-f, 짝수 자리)." };
  return { value: v };
}

// ---------------------------------------------------------------- UI state

let mode = "file";
let file = null;
let last = null; // { source, result, elapsedMs }
let runSeq = 0; // only the most recent run may update the UI

const ui = {
  tabs: { file: $("#tab-file"), text: $("#tab-text") },
  panels: { file: $("#panel-file"), text: $("#panel-text") },
  dropzone: $("#dropzone"),
  fileInput: $("#file-input"),
  fileInfo: $("#file-info"),
  text: $("#text-input"),
  groups: $("#groups"),
  xof: $("#xof-len"),
  expected: $("#expected"),
  run: $("#run"),
  cancel: $("#cancel"),
  progress: $("#progress"),
  status: $("#status"),
  results: $("#results"),
  verdict: $("#verdict"),
  meta: $("#meta"),
  rows: $("#rows"),
};

function buildAlgorithmList() {
  const groups = new Map();
  for (const a of ALGOS) {
    if (!groups.has(a.category)) groups.set(a.category, []);
    groups.get(a.category).push(a);
  }
  for (const [category, list] of groups) {
    const g = document.createElement("div");
    g.className = "group";
    const h = document.createElement("h3");
    h.textContent = category;
    g.append(h);
    for (const a of list) {
      const label = document.createElement("label");
      label.className = "algo";
      label.title = a.description;
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = a.name;
      cb.checked = true;
      const code = document.createElement("code");
      code.textContent = a.name;
      const bits = document.createElement("span");
      bits.className = "hint";
      bits.style.margin = "0";
      bits.textContent = a.xof ? `기본 ${a.bits}비트` : `${a.bits}비트`;
      label.append(cb, code, bits);
      if (a.xof) label.append(badge("XOF", "xof"));
      if (a.deprecated) label.append(badge("DEPRECATED", "dep"));
      g.append(label);
    }
    ui.groups.append(g);
  }
}

function badge(text, cls) {
  const b = document.createElement("span");
  b.className = `badge ${cls}`;
  b.textContent = text;
  return b;
}

const checkboxes = () => [...ui.groups.querySelectorAll("input[type=checkbox]")];
const selectedAlgos = () => checkboxes().filter((c) => c.checked).map((c) => c.value);
const setSelection = (pred) => {
  checkboxes().forEach((c) => (c.checked = pred(c.value)));
  onOptionsChanged();
};

/**
 * Drops the previous result and verdict AND abandons any run in progress.
 * Called whenever the input or the computation options change and at the
 * start of every run, so a result (and its OK verdict) is only ever shown for
 * the latest successful run with the current input and options. Bumping
 * `runSeq` makes the in-flight run ignore its own completion and progress.
 */
function invalidateResults() {
  const wasRunning = pending !== null;
  ++runSeq;
  cancelJob();
  setBusy(false);
  showStatus(
    wasRunning && mode === "file"
      ? "입력이나 옵션이 바뀌어 진행 중이던 계산을 중단했습니다. 다시 계산하려면 '해시 계산'을 누르세요."
      : "",
  );
  last = null;
  ui.results.hidden = true;
  ui.verdict.hidden = true;
  ui.rows.replaceChildren();
  ui.meta.textContent = "";
}

function setMode(next) {
  if (next !== mode) invalidateResults();
  mode = next;
  for (const m of ["file", "text"]) {
    ui.tabs[m].setAttribute("aria-selected", String(m === mode));
    ui.panels[m].hidden = m !== mode;
  }
  if (mode === "text") scheduleTextRun(0);
}

function setFile(f) {
  invalidateResults();
  file = f;
  ui.fileInfo.textContent = f ? `${f.name} · ${fmtBytes(f.size)}` : "";
  if (f) start();
}

function readXofLen() {
  const raw = ui.xof.value.trim();
  if (!raw) return { value: null };
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > MAX_XOF_LEN) {
    return { error: `XOF 출력 길이는 1~${MAX_XOF_LEN} 사이의 정수여야 합니다.` };
  }
  return { value: n };
}

function setBusy(busy) {
  ui.run.disabled = busy;
  ui.cancel.hidden = !busy;
  ui.progress.hidden = !busy;
}

// ---------------------------------------------------------------- run

async function start() {
  invalidateResults();
  const algos = selectedAlgos();
  if (!algos.length) return showStatus("알고리즘을 하나 이상 선택하세요.");
  const xof = readXofLen();
  if (xof.error) return showStatus(xof.error);

  let source;
  let label;
  let total;
  if (mode === "file") {
    if (!file) return showStatus("파일을 선택하세요.");
    source = file;
    label = file.name;
    total = file.size;
  } else {
    source = new TextEncoder().encode(ui.text.value);
    label = "텍스트 입력";
    total = source.byteLength;
  }

  const myRun = ++runSeq;
  setBusy(mode === "file");
  ui.progress.value = 0;
  ui.progress.max = Math.max(total, 1);
  const startedAt = performance.now();
  showStatus(mode === "file" ? `계산 중… 0 / ${fmtBytes(total)}` : "계산 중…");

  try {
    const { result, elapsedMs } = await runJob({
      source,
      algos,
      xofLen: xof.value,
      onProgress: (bytes) => {
        if (myRun !== runSeq) return;
        ui.progress.value = bytes;
        const ms = performance.now() - startedAt;
        showStatus(`계산 중… ${fmtBytes(bytes)} / ${fmtBytes(total)} · ${fmtRate(bytes, ms)}`);
      },
    });
    if (myRun !== runSeq) return;
    last = { label, result, elapsedMs, xofLen: xof.value };
    renderResults();
    showStatus(`완료 · ${fmtBytes(result.size)} · ${(elapsedMs / 1000).toFixed(2)}초 · ${fmtRate(result.size, elapsedMs)}`);
  } catch (err) {
    if (myRun !== runSeq) return; // superseded by a newer run
    if (err instanceof Cancelled) showStatus("취소했습니다.");
    else showStatus(`오류: ${err.message}`);
  } finally {
    if (myRun === runSeq) setBusy(false);
  }
}

function showStatus(text) {
  ui.status.textContent = text;
}

function renderResults() {
  if (!last) return;
  const { label, result, elapsedMs } = last;
  ui.results.hidden = false;
  ui.meta.textContent = `${label} · ${result.size.toLocaleString()} 바이트 · ${(elapsedMs / 1000).toFixed(3)}초`;
  ui.rows.replaceChildren();
  for (const [name, hex] of Object.entries(result.hashes)) {
    const tr = document.createElement("tr");
    tr.dataset.algo = name;
    const tdName = document.createElement("td");
    tdName.className = "name";
    tdName.textContent = name;
    if (BY_NAME.get(name)?.deprecated) tdName.append(" ", badge("DEPRECATED", "dep"));
    const tdHex = document.createElement("td");
    tdHex.className = "hex";
    tdHex.textContent = hex;
    const tdAct = document.createElement("td");
    tdAct.className = "act";
    const copy = document.createElement("button");
    copy.textContent = "복사";
    copy.addEventListener("click", () => copyText(hex, `${name} 다이제스트를 복사했습니다.`));
    tdAct.append(copy);
    tr.append(tdName, tdHex, tdAct);
    ui.rows.append(tr);
  }
  renderVerdict();
}

function renderVerdict() {
  const v = ui.verdict;
  ui.rows.querySelectorAll("tr.match").forEach((tr) => tr.classList.remove("match"));
  const exp = normalizeExpected(ui.expected.value);
  if (!last || exp.empty) {
    v.hidden = true;
    return;
  }
  v.hidden = false;
  if (exp.error) return setVerdict("warn", exp.error);

  const entries = Object.entries(last.result.hashes);
  if (entries.length === 1) {
    const [name, hex] = entries[0];
    const want = outputHexLen(name, last.xofLen);
    if (exp.value.length !== want) {
      return setVerdict("warn", `길이가 다릅니다: 기댓값은 ${exp.value.length}자리, ${name}은(는) ${want}자리입니다.`);
    }
    if (hex === exp.value) {
      ui.rows.firstElementChild?.classList.add("match");
      return setVerdict("ok", `OK — ${name} 일치`);
    }
    return setVerdict("bad", `MISMATCH — ${name} 불일치`);
  }
  const matches = entries.filter(([, hex]) => hex === exp.value).map(([name]) => name);
  matches.forEach((name) => ui.rows.querySelector(`tr[data-algo="${name}"]`)?.classList.add("match"));
  if (matches.length) setVerdict("ok", `일치: ${matches.join(", ")}`);
  else setVerdict("bad", "일치하는 알고리즘이 없습니다.");
}

function setVerdict(kind, text) {
  ui.verdict.className = `banner ${kind}`;
  ui.verdict.textContent = text;
}

function resultJson() {
  return JSON.stringify(
    { source: last.label, size: last.result.size, hashes: last.result.hashes },
    null,
    2,
  );
}

async function copyText(text, okMessage) {
  try {
    await navigator.clipboard.writeText(text);
    showStatus(okMessage);
  } catch {
    showStatus("클립보드에 복사할 수 없습니다 (브라우저 권한을 확인하세요).");
  }
}

function downloadJson() {
  const blob = new Blob([resultJson() + "\n"], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${last.label.replace(/[\\/:*?"<>|]+/g, "_")}.hashes.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// Text mode hashes as you type (debounced); file mode waits for the button.
let textTimer = 0;
function scheduleTextRun(delay = 200) {
  clearTimeout(textTimer);
  textTimer = setTimeout(() => mode === "text" && start(), delay);
}

function onOptionsChanged() {
  invalidateResults();
  if (mode === "text") scheduleTextRun();
}

// ---------------------------------------------------------------- wiring

buildAlgorithmList();
ui.tabs.file.addEventListener("click", () => setMode("file"));
ui.tabs.text.addEventListener("click", () => setMode("text"));
ui.dropzone.addEventListener("click", () => ui.fileInput.click());
ui.dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    ui.fileInput.click();
  }
});
ui.fileInput.addEventListener("change", () => {
  const f = ui.fileInput.files[0] ?? null;
  // Reset so that picking the same file again (e.g. after a drag-and-drop of
  // another file) still fires "change".
  ui.fileInput.value = "";
  if (f) setFile(f);
});
for (const ev of ["dragenter", "dragover"]) {
  ui.dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    ui.dropzone.classList.add("over");
  });
}
for (const ev of ["dragleave", "drop"]) {
  ui.dropzone.addEventListener(ev, () => ui.dropzone.classList.remove("over"));
}
ui.dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  const f = e.dataTransfer?.files?.[0];
  if (f) setFile(f);
});
ui.text.addEventListener("input", () => {
  invalidateResults();
  scheduleTextRun();
});
ui.groups.addEventListener("change", onOptionsChanged);
ui.xof.addEventListener("input", onOptionsChanged);
ui.expected.addEventListener("input", renderVerdict);
$("#sel-all").addEventListener("click", () => setSelection(() => true));
$("#sel-none").addEventListener("click", () => setSelection(() => false));
$("#sel-modern").addEventListener("click", () => setSelection((n) => MODERN.includes(n)));
ui.run.addEventListener("click", start);
ui.cancel.addEventListener("click", cancelJob);
$("#copy-json").addEventListener("click", () => last && copyText(resultJson(), "JSON을 복사했습니다."));
$("#download-json").addEventListener("click", () => last && downloadJson());

if (new URLSearchParams(location.search).has("selftest")) {
  const { runSelfTest } = await import("./selftest.js");
  runSelfTest({ hash, runJob, ui, setMode, setFile, start, renderVerdict, Cancelled });
}
