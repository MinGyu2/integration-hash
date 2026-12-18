// In-browser self-test, loaded only with `?selftest` in the URL.
// Writes "SELFTEST: PASS|FAIL" into #selftest and the page title, so it can be
// run headlessly: google-chrome --headless --dump-dom "http://localhost:8000/demo/?selftest"

const VECTORS = {
  sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  "sha3-256": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
  blake3: "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
  lsh256: "5fbf365daea5446a7053c52b57404d77a07a5f48a1f7c1963a0898ba1b714741",
  lsh512:
    "a3d93cfe60dc1aacdd3bd4bef0a6985381a396c7d49d9fd177795697c3535208b5c57224bef21084d42083e95a4bd8eb33e869812b65031c428819a1e7ce596d",
  sm3: "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
  md5: "900150983cd24fb0d6963f7d28e17f72",
  sha1: "a9993e364706816aba3e25717850c26c9cd0d89d",
};

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function sameJson(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function patternBytes(n) {
  const out = new Uint8Array(n);
  let x = 0x12345678;
  for (let i = 0; i < n; i++) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5; // xorshift32
    out[i] = x & 0xff;
  }
  return out;
}

async function waitFor(pred, what, timeoutMs = 30000) {
  const t0 = performance.now();
  while (!pred()) {
    if (performance.now() - t0 > timeoutMs) throw new Error(`시간 초과: ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

export async function runSelfTest({ hash, runJob, ui, setMode, setFile, start, renderVerdict, Cancelled }) {
  const card = document.querySelector("#selftest-card");
  const out = document.querySelector("#selftest");
  card.hidden = false;
  const lines = [];
  let failed = 0;
  const log = (s) => {
    lines.push(s);
    out.textContent = lines.join("\n");
    console.log(s);
  };
  const test = async (name, fn) => {
    try {
      const note = await fn();
      log(`PASS  ${name}${note ? ` (${note})` : ""}`);
    } catch (e) {
      failed++;
      log(`FAIL  ${name}: ${e.message}`);
    }
  };
  const enc = new TextEncoder();
  const all = [...ui.groups.querySelectorAll("input[type=checkbox]")].map((c) => c.value);

  await test("공식 벡터 'abc' (메인 스레드 WASM)", () => {
    const r = JSON.parse(hash("all", enc.encode("abc")));
    assert(Object.keys(r.hashes).length === 17, "17개가 아님");
    for (const [k, v] of Object.entries(VECTORS)) assert(r.hashes[k] === v, `${k} 불일치`);
  });

  await test("워커: 텍스트 입력 == 메인 스레드", async () => {
    const data = enc.encode("abc");
    const { result } = await runJob({ source: data, algos: all, xofLen: null });
    assert(sameJson(result, JSON.parse(hash("all", enc.encode("abc")))), "결과 다름");
  });

  await test("워커: 8 MiB Blob 스트리밍, 17개 알고리즘 == 한 번에 계산", async () => {
    const bytes = patternBytes(8 * 1024 * 1024 + 12345);
    let progressEvents = 0;
    const { result, elapsedMs } = await runJob({
      source: new Blob([bytes]),
      algos: all,
      xofLen: null,
      onProgress: () => progressEvents++,
    });
    const expected = JSON.parse(hash("all", bytes));
    assert(result.size === bytes.length, "크기 다름");
    assert(sameJson(result.hashes, expected.hashes), "다이제스트 다름");
    return `${(elapsedMs / 1000).toFixed(2)}초, 진행 이벤트 ${progressEvents}회`;
  });

  await test("워커: xof_len 16", async () => {
    const { result } = await runJob({ source: enc.encode("abc"), algos: ["shake128", "blake3", "sha256"], xofLen: 16 });
    assert(result.hashes.shake128 === "5881092dd818bf5cf8a3ddb793fbcba7", "shake128");
    assert(result.hashes.blake3 === "6437b3ac38465133ffb63b75273a8db5", "blake3");
    assert(result.hashes.sha256 === VECTORS.sha256, "sha256은 영향 없어야 함");
  });

  await test("워커: 잘못된 알고리즘은 오류", async () => {
    try {
      await runJob({ source: enc.encode(""), algos: ["sha256", "whirlpool"], xofLen: null });
    } catch (e) {
      assert(/unknown algorithm 'whirlpool'/.test(e.message), e.message);
      return;
    }
    throw new Error("오류가 나지 않음");
  });

  await test("워커: 취소 후 새 작업 정상 동작", async () => {
    const big = runJob({ source: new Blob([patternBytes(64 * 1024 * 1024)]), algos: all, xofLen: null });
    await new Promise((r) => setTimeout(r, 50));
    const next = runJob({ source: enc.encode("abc"), algos: ["sha256"], xofLen: null }); // cancels `big`
    let cancelled = false;
    await big.catch((e) => (cancelled = e instanceof Cancelled));
    assert(cancelled, "이전 작업이 취소되지 않음");
    const { result } = await next;
    assert(result.hashes.sha256 === VECTORS.sha256, "새 작업 결과 다름");
  });

  const only = (names) => {
    ui.groups.querySelectorAll("input[type=checkbox]").forEach((c) => (c.checked = names.includes(c.value)));
  };
  const runUi = async () => {
    ui.status.textContent = "";
    await start();
    await waitFor(() => ui.status.textContent.startsWith("완료"), "UI 계산 완료");
  };

  await test("UI: 텍스트 모드 + 검증 OK / MISMATCH / 길이 오류", async () => {
    setMode("text");
    ui.text.value = "abc";
    only(["sha256"]);
    ui.expected.value = VECTORS.sha256.toUpperCase();
    await runUi();
    assert(ui.rows.children.length === 1, "행 개수");
    assert(ui.verdict.classList.contains("ok") && /OK/.test(ui.verdict.textContent), `판정: ${ui.verdict.textContent}`);
    ui.expected.value = "0".repeat(64);
    renderVerdict();
    assert(ui.verdict.classList.contains("bad") && /MISMATCH/.test(ui.verdict.textContent), "MISMATCH 아님");
    ui.expected.value = "00";
    renderVerdict();
    assert(ui.verdict.classList.contains("warn"), "길이 경고 아님");
    ui.expected.value = "";
    renderVerdict();
  });

  await test("UI: 여러 알고리즘 중 일치하는 행 표시", async () => {
    only(["md5", "sha1", "sha256"]);
    ui.expected.value = VECTORS.sha1;
    await runUi();
    const matched = [...ui.rows.querySelectorAll("tr.match")].map((tr) => tr.dataset.algo);
    assert(sameJson(matched, ["sha1"]), `일치 행: ${matched}`);
    ui.expected.value = "";
    renderVerdict();
  });

  await test("UI: 파일 모드 (File 객체)", async () => {
    setMode("file");
    only(all);
    const bytes = patternBytes(1_000_003);
    ui.status.textContent = "";
    setFile(new File([bytes], "테스트 파일.bin"));
    await waitFor(() => ui.status.textContent.startsWith("완료"), "파일 계산 완료");
    assert(ui.rows.children.length === 17, "행 개수");
    assert(ui.meta.textContent.includes("테스트 파일.bin"), "파일명 표시");
    const shown = Object.fromEntries([...ui.rows.children].map((tr) => [tr.dataset.algo, tr.querySelector(".hex").textContent]));
    assert(sameJson(shown, JSON.parse(hash("all", bytes)).hashes), "표시된 다이제스트 다름");
  });

  const resultsGone = () =>
    ui.results.hidden && ui.verdict.hidden && ui.rows.children.length === 0 && !ui.meta.textContent;

  await test("UI: 새 계산을 취소하면 이전 결과·OK 판정이 남지 않음", async () => {
    setMode("text");
    ui.text.value = "abc";
    only(["sha256"]);
    ui.expected.value = VECTORS.sha256;
    await runUi();
    assert(!ui.results.hidden && ui.verdict.classList.contains("ok"), "준비 단계: OK가 보여야 함");
    setMode("file");
    assert(resultsGone(), "모드 전환 후 이전 결과가 남음");
    setFile(new File([new Uint8Array(256 * 1024 * 1024)], "big.bin")); // long enough to cancel
    assert(resultsGone(), "새 파일 선택 후 이전 결과가 남음");
    await waitFor(() => !ui.cancel.hidden, "취소 버튼 표시");
    ui.cancel.click();
    await waitFor(() => ui.status.textContent === "취소했습니다.", "취소 상태");
    assert(resultsGone(), "취소 후 이전 결과가 남음");
    ui.expected.value = "";
  });

  const computeSmallFile = async (algos) => {
    setMode("file");
    only(algos);
    ui.xof.value = "";
    ui.status.textContent = "";
    setFile(new File([patternBytes(1000)], "small.bin"));
    await waitFor(() => ui.status.textContent.startsWith("완료"), "계산 완료");
    assert(!ui.results.hidden && ui.rows.children.length === algos.length, "준비 단계: 결과가 보여야 함");
  };
  const setXof = (v) => {
    ui.xof.value = v;
    ui.xof.dispatchEvent(new Event("input"));
  };
  const toggleAlgo = (name, checked) => {
    const cb = ui.groups.querySelector(`input[value="${name}"]`);
    cb.checked = checked;
    cb.dispatchEvent(new Event("change", { bubbles: true }));
  };
  // Keeps watching for `ms`: the abandoned run must never bring results back.
  const staysGone = async (ms, what) => {
    const t0 = performance.now();
    while (performance.now() - t0 < ms) {
      assert(resultsGone(), `${what}: 이전 계산 결과가 다시 표시됨 (${ui.meta.textContent})`);
      assert(!ui.status.textContent.startsWith("완료"), `${what}: 상태가 '완료'로 바뀜`);
      await new Promise((r) => setTimeout(r, 25));
    }
  };
  // A file large enough to still be hashing when the options change.
  const bigFile = () => new File([new Uint8Array(64 * 1024 * 1024)], "A-big.bin");

  await test("UI: 알고리즘을 바꾸면 결과가 무효화됨", async () => {
    await computeSmallFile(["md5", "sha256"]);
    toggleAlgo("sha1", true);
    assert(resultsGone(), "알고리즘 변경 후 결과가 남음");
  });

  await test("UI: XOF 길이만 바꿔도 결과가 무효화됨", async () => {
    await computeSmallFile(["shake128"]);
    setXof("8");
    assert(resultsGone(), "XOF 길이 변경 후 결과가 남음");
    setXof("");
  });

  await test("UI: 계산 중 알고리즘 전체 해제 → 다른 파일 선택 시 이전 결과가 다시 나타나지 않음", async () => {
    setMode("file");
    only(["sha256"]);
    setXof("");
    setFile(bigFile());
    await waitFor(() => !ui.cancel.hidden, "A 계산 시작");
    only([]);
    ui.groups.dispatchEvent(new Event("change"));
    setFile(new File([enc.encode("abcd")], "B.txt")); // no algorithm selected -> does not start
    // Core check first: A's result must never come back while B is selected.
    await staysGone(3000, "전체 해제 후 B 선택");
    assert(/알고리즘을 하나 이상/.test(ui.status.textContent), `상태: ${ui.status.textContent}`);
    assert(ui.cancel.hidden && ui.progress.hidden, "중단 후에도 진행 UI가 남음");
  });

  await test("UI: 계산 중 XOF 길이 변경 시 이전 결과가 다시 나타나지 않음", async () => {
    setMode("file");
    only(["shake128"]);
    setXof("");
    setFile(bigFile());
    await waitFor(() => !ui.cancel.hidden, "A 계산 시작");
    setXof("8");
    await staysGone(3000, "XOF 변경"); // core check first
    assert(/중단했습니다/.test(ui.status.textContent), `상태: ${ui.status.textContent}`);
    assert(ui.cancel.hidden && ui.progress.hidden, "중단 후에도 진행 UI가 남음");
    setXof("");
  });

  await test("UI: 중단 뒤 다시 계산하면 새 옵션으로 정상 계산됨", async () => {
    only(["shake128"]);
    setXof("8");
    ui.status.textContent = "";
    setFile(new File([enc.encode("abc")], "abc.txt"));
    await waitFor(() => ui.status.textContent.startsWith("완료"), "재계산");
    assert(ui.rows.querySelector(".hex").textContent === "5881092dd818bf5c", "XOF 8바이트 결과");
    setXof("");
  });

  await test("UI: 파일 선택기 → 드롭 → 같은 파일 재선택", async () => {
    setMode("file");
    only(["sha256"]);
    const a = new File([enc.encode("abc")], "a.txt");
    const b = new File([enc.encode("abcd")], "b.txt");
    const pick = async (f) => {
      const dt = new DataTransfer();
      dt.items.add(f);
      ui.status.textContent = "";
      ui.fileInput.files = dt.files;
      ui.fileInput.dispatchEvent(new Event("change"));
      await waitFor(() => ui.status.textContent.startsWith("완료"), `${f.name} 계산`);
      assert(ui.fileInput.value === "", "파일 선택기 값이 초기화되지 않음");
    };
    const drop = async (f) => {
      const dt = new DataTransfer();
      dt.items.add(f);
      ui.status.textContent = "";
      ui.dropzone.dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
      await waitFor(() => ui.status.textContent.startsWith("완료"), `${f.name} 드롭 계산`);
    };
    const shownHex = () => ui.rows.querySelector("tr .hex")?.textContent;
    await pick(a);
    assert(ui.meta.textContent.startsWith("a.txt") && shownHex() === VECTORS.sha256, "A 결과");
    await drop(b);
    assert(ui.meta.textContent.startsWith("b.txt"), "B 결과");
    await pick(a);
    assert(ui.meta.textContent.startsWith("a.txt") && shownHex() === VECTORS.sha256, "A 재선택 결과");
  });

  const total = lines.length;
  const verdict = failed ? `SELFTEST: FAIL (${failed}/${total} 실패)` : `SELFTEST: PASS (${total}/${total})`;
  log(verdict);
  document.title = failed ? "SELFTEST FAIL" : "SELFTEST PASS";
  document.body.dataset.selftest = failed ? "fail" : "pass";
}
