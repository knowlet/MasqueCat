// MasqueCat / tailcat web app. Plain JavaScript, no build step. The Go side
// (main_js.go) exposes globals tailcatListen and tailcatDial.

const CHUNK = 64 * 1024;
const KEY_STORAGE = "tailcat-web-key";

const params = new URLSearchParams(location.search);
const verbose = params.has("verbose");

// tcTest is the state surface polled by the headless-browser
// integration test (web/wasm_test.go). Install it before any async startup work
// so configuration failures are observable instead of becoming invisible
// top-level module rejections.
window.tcTest = {
  ready: false,
  listenAddr: null,
  recvBytes: 0,
  recvSha256: null,
  recvDone: false,
  sentBytes: 0,
  sentSha256: null,
  sendDone: false,
  errors: [],
};
window.addEventListener("error", (e) => window.tcTest.errors.push(String(e.message)));
window.addEventListener("unhandledrejection", (e) => window.tcTest.errors.push(String(e.reason)));

const $ = (id) => document.getElementById(id);
const setStatus = (msg) => { $("status").textContent = msg; };

// A DERP map is only required by the legacy tc... path. mc... MasqueCat
// clients use the relay URL embedded in the connection token and WebTransport.
async function pickDERPMapURL() {
  if (params.get("derpmap")) {
    return new URL(params.get("derpmap"), location.href).toString();
  }
  const sameOrigin = new URL("derpmap.json", location.href).toString();
  try {
    const resp = await fetch(sameOrigin, { method: "GET" });
    if (resp.ok) {
      if (resp.body) {
        await resp.body.cancel();
      }
      return sameOrigin;
    }
  } catch (e) {}
  throw new Error("No DERP map configured; legacy tc... mode needs ?derpmap=https://... or /derpmap.json");
}

let derpMapURL = null;
let derpMapError = null;
try {
  derpMapURL = await pickDERPMapURL();
} catch (err) {
  derpMapError = err instanceof Error ? err : new Error(String(err));
}

function configuredDERPMapURL() {
  if (derpMapURL) {
    return derpMapURL;
  }
  throw derpMapError || new Error("No DERP map configured");
}

function dialOptions(addr) {
  const options = { addr, verbose };
  if (!addr.startsWith("mc")) {
    options.derpMapURL = configuredDERPMapURL();
  }
  return options;
}

async function hex(digest) {
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(bytes) {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

function countProgress(stream, total, wireBytes) {
  const ofMB = wireBytes > 0 ? ` of ${(wireBytes / (1 << 20)).toFixed(1)} MB` : "";
  const bar = $("load-progress");
  let loaded = 0;
  return stream.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      loaded += chunk.byteLength;
      if (total > 0) {
        bar.value = loaded / total;
        const pct = Math.min(100, Math.floor(100 * loaded / total));
        setStatus(`Loading WebAssembly… ${pct}%${ofMB}`);
      } else {
        setStatus(`Loading WebAssembly…`);
      }
      controller.enqueue(chunk);
    },
  }));
}

async function fetchWasm() {
  const gz = await fetch("main.wasm.gz");
  if (gz.ok) {
    const size = Number(gz.headers.get("Content-Length")) || 0;
    const wasm = countProgress(gz.body, size, size)
      .pipeThrough(new DecompressionStream("gzip"));
    return new Response(wasm, { headers: { "Content-Type": "application/wasm" } });
  }

  const resp = await fetch("main.wasm");
  if (!resp.ok) {
    throw new Error(`fetching main.wasm: ${resp.status}`);
  }
  const total = Number(resp.headers.get("X-Uncompressed-Size")) ||
    Number(resp.headers.get("Content-Length")) || 0;
  const wireBytes = Number(resp.headers.get("X-Compressed-Size")) ||
    Number(resp.headers.get("Content-Length")) || 0;
  const counted = countProgress(resp.body, total, wireBytes);
  return new Response(counted, { headers: { "Content-Type": "application/wasm" } });
}

const ready = new Promise((resolve) => { globalThis.onTailcatReady = resolve; });
const go = new Go();
let wasmReady = false;
try {
  const { instance } = await WebAssembly.instantiateStreaming(fetchWasm(), go.importObject);
  go.run(instance);
  await ready;
  wasmReady = true;
} catch (err) {
  const startupError = err instanceof Error ? err : new Error(String(err));
  window.tcTest.errors.push(String(startupError));
  setStatus("Startup failed: " + startupError.message);
}

if (wasmReady) {
  window.tcTest.ready = true;
  $("load-progress").remove();
  if (derpMapError) {
    setStatus("Ready for mc… MasqueCat. Legacy tc… listen/send needs a DERP map.");
  } else {
    setStatus("Ready. mc… uses MasqueCat/WebTransport; tc… uses legacy DERP.");
  }
  $("listen-btn").disabled = false;
  $("send-btn").disabled = false;
  $("send-text-btn").disabled = false;
}

// --- Receive side (legacy tc... listener for now) ---

async function startListener() {
  $("listen-btn").disabled = true;
  setStatus("Starting legacy browser listener…");
  const persist = $("persist-key").checked;
  const privateKey = persist ? (localStorage.getItem(KEY_STORAGE) || "") : "";
  try {
    const ln = await tailcatListen({ derpMapURL: configuredDERPMapURL(), privateKey, verbose, onConnection });
    if (persist) {
      localStorage.setItem(KEY_STORAGE, ln.privateKeyJSON);
    }
    $("listen-addr").textContent = ln.addr;
    $("listen-info").classList.remove("hidden");
    setStatus("Listening. Share the address with the sender.");
    window.tcTest.listenAddr = ln.addr;
  } catch (err) {
    setStatus("Listen failed: " + err.message);
    window.tcTest.errors.push(String(err));
    $("listen-btn").disabled = false;
  }
}

function onConnection(conn) {
  if (params.get("sink") === "hash") {
    hashSink(conn);
    return;
  }
  const li = document.createElement("li");
  const btn = document.createElement("button");
  btn.textContent = "Save incoming file…";
  const textBtn = document.createElement("button");
  textBtn.textContent = "Show as text";
  const progress = document.createElement("span");
  li.append(btn, " ", textBtn, " ", progress);
  $("incoming").append(li);
  const chose = () => {
    btn.disabled = true;
    textBtn.disabled = true;
  };
  textBtn.onclick = () => {
    chose();
    receiveText(conn, li, progress);
  };
  btn.onclick = async () => {
    chose();
    await receiveFile(conn, progress);
  };
}

async function receiveFile(conn, progress) {
  let writer;
  let n = 0;
  let committed = false;
  let failure;
  try {
    const handle = await showSaveFilePicker({ suggestedName: "tailcat-download" });
    writer = await handle.createWritable();
    for (let chunk; (chunk = await conn.read()) !== null; ) {
      await writer.write(chunk);
      n += chunk.length;
      progress.textContent = `${n} bytes`;
    }
    await writer.close();
    committed = true;
  } catch (err) {
    failure = err;
  }

  // File-system writes are staged until close(). On any earlier failure,
  // discard the staged file and release the writable stream. Closing the
  // transport is independent, so neither cleanup can prevent the other.
  const cleanup = [];
  if (writer && !committed) cleanup.push(Promise.resolve().then(() => writer.abort()));
  cleanup.push(Promise.resolve().then(() => conn.close()));
  const results = await Promise.allSettled(cleanup);
  const cleanupErrors = results.filter(result => result.status === "rejected")
    .map(result => String(result.reason));

  if (!committed) {
    progress.textContent = "failed: " + (failure?.message ?? String(failure));
    window.tcTest.errors.push(String(failure), ...cleanupErrors);
  } else if (cleanupErrors.length) {
    // The file was committed successfully even though transport cleanup failed.
    progress.textContent = `saved ${n} bytes; connection cleanup failed`;
    window.tcTest.errors.push(...cleanupErrors);
  } else {
    progress.textContent = `done, ${n} bytes`;
  }
}

async function receiveText(conn, li, progress) {
  try {
    const chunks = [];
    let n = 0;
    let cleanupFailed = false;
    try {
      for (let chunk; (chunk = await conn.read()) !== null; ) {
        chunks.push(chunk);
        n += chunk.length;
        progress.textContent = `${n} bytes`;
      }
    } finally {
      // Close is terminal: await it exactly once without replacing a read failure.
      try {
        await conn.close();
      } catch (err) {
        cleanupFailed = true;
        window.tcTest.errors.push("Text receive cleanup failed: " + String(err));
      }
    }
    const all = new Uint8Array(n);
    let off = 0;
    for (const c of chunks) {
      all.set(c, off);
      off += c.length;
    }
    const text = new TextDecoder().decode(all);
    const box = document.createElement("code");
    box.className = "recv-text";
    box.textContent = text;
    const copyBtn = document.createElement("button");
    copyBtn.textContent = "Copy";
    copyBtn.onclick = () => navigator.clipboard.writeText(text);
    li.append(box, copyBtn);
    progress.textContent = cleanupFailed ? `done, ${n} bytes (connection cleanup failed)` : `done, ${n} bytes`;
  } catch (err) {
    progress.textContent = "failed: " + (err?.message ?? String(err));
    window.tcTest.errors.push(String(err));
  }
}

async function hashSink(conn) {
  const chunks = [];
  let n = 0;
  for (let chunk; (chunk = await conn.read()) !== null; ) {
    chunks.push(chunk);
    n += chunk.length;
    window.tcTest.recvBytes = n;
  }
  const all = new Uint8Array(n);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.length;
  }
  window.tcTest.recvSha256 = await sha256Hex(all);
  window.tcTest.recvDone = true;
  conn.close();
}

$("listen-btn").onclick = startListener;
$("copy-addr").onclick = () => navigator.clipboard.writeText($("listen-addr").textContent);

// --- Send side: mc... => WebTransport/MasqueCat, tc... => legacy DERP ---

async function sendStream(addr, size, readChunk, progressEl) {
  window.tcTest.sendDone = false;
  window.tcTest.sentBytes = 0;
  progressEl.textContent = "";
  const conn = await tailcatDial(dialOptions(addr));
  let off = 0;
  let complete = false;
  try {
    while (off < size) {
      const chunk = await readChunk(off, Math.min(CHUNK, size - off));
      await conn.write(chunk);
      off += chunk.length;
      progressEl.textContent = `${off} / ${size} bytes`;
    }
    await conn.closeWrite();
    while ((await conn.read()) !== null) {}
    complete = true;
  } finally {
    // close and abort return promises that settle when teardown finishes.
    // Wait for them so completion (and a retry) is never reported while the
    // previous client is still shutting down. A cleanup failure must not
    // replace the error that ended an incomplete transfer.
    const teardown = complete ? conn.close() : conn.abort ? conn.abort() : conn.close();
    if (complete) {
      await teardown;
    } else {
      await Promise.resolve(teardown).catch(() => {});
    }
  }
  window.tcTest.sentBytes = off;
  window.tcTest.sendDone = true;
  progressEl.textContent = `sent ${off} bytes`;
}

$("send-btn").onclick = async () => {
  const addr = $("send-addr").value.trim();
  const file = $("send-file").files[0];
  if (!addr || !file) {
    setStatus("Enter an address and pick a file first.");
    return;
  }
  $("send-btn").disabled = true;
  setStatus(addr.startsWith("mc") ? "Connecting over MasqueCat WebTransport…" : "Connecting over legacy DERP…");
  try {
    await sendStream(addr, file.size,
      async (off, n) => new Uint8Array(await file.slice(off, off + n).arrayBuffer()),
      $("send-progress"));
    setStatus("Done.");
  } catch (err) {
    setStatus("Send failed: " + err.message);
    window.tcTest.errors.push(String(err));
  }
  $("send-btn").disabled = false;
};

$("send-text-btn").onclick = async () => {
  const addr = $("send-addr").value.trim();
  const text = $("send-text").value;
  if (!addr || !text) {
    setStatus("Enter an address and type some text first.");
    return;
  }
  $("send-text-btn").disabled = true;
  setStatus(addr.startsWith("mc") ? "Connecting over MasqueCat WebTransport…" : "Connecting over legacy DERP…");
  try {
    const data = new TextEncoder().encode(text);
    await sendStream(addr, data.length,
      async (off, n) => data.subarray(off, off + n),
      $("send-progress"));
    setStatus("Done.");
  } catch (err) {
    setStatus("Send failed: " + err.message);
    window.tcTest.errors.push(String(err));
  }
  $("send-text-btn").disabled = false;
};

// --- Test automation via query parameters ---

if (params.get("mode") === "listen") {
  startListener();
} else if (params.get("mode") === "send") {
  const addr = params.get("addr");
  const size = parseInt(params.get("bytes"), 10);
  const data = new Uint8Array(size);
  for (let off = 0; off < size; off += CHUNK) {
    crypto.getRandomValues(data.subarray(off, Math.min(off + CHUNK, size)));
  }
  window.tcTest.sentSha256 = await sha256Hex(data);
  try {
    await sendStream(addr, size, async (off, n) => data.subarray(off, off + n), $("send-progress"));
  } catch (err) {
    window.tcTest.errors.push(String(err));
  }
}
