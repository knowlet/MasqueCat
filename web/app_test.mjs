import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

// Test the actual transfer function without starting Go/WASM or replacing a
// browser. The browser integration suite separately covers DOM and transport.
const source = await readFile(new URL("./app.js", import.meta.url), "utf8");
const start = source.indexOf("async function sendStream(");
const end = source.indexOf('\n$("send-btn").onclick', start);
assert.ok(start >= 0 && end > start, "sendStream source must be present");
const makeSendStream = new Function(
  "tailcatDial", "dialOptions", "CHUNK", "window",
  `${source.slice(start, end)}\nreturn sendStream;`,
);

function fixture(failure, teardown) {
  const error = new Error(`fixture ${failure} failure`);
  const calls = { close: 0, abort: 0, write: 0, closeWrite: 0, read: 0 };
  const state = { tcTest: { sendDone: false, sentBytes: 0 } };
  const progress = { textContent: "" };
  const conn = {
    async write() {
      calls.write++;
      if (failure === "write") throw error;
    },
    async closeWrite() {
      calls.closeWrite++;
      if (failure === "closeWrite") throw error;
    },
    async read() {
      calls.read++;
      if (failure === "read") throw error;
      return null;
    },
    close() { calls.close++; return teardown?.promise; },
    abort() { calls.abort++; return teardown?.promise; },
  };
  const send = makeSendStream(
    async () => {
      if (failure === "dial") throw error;
      return conn;
    },
    (addr) => ({ addr }), 64 * 1024, state,
  );
  const run = () => send("mc-fixture", 3, async () => {
    if (failure === "readChunk") throw error;
    return Uint8Array.of(1, 2, 3);
  }, progress);
  return { run, error, calls, state, progress };
}

for (const failure of ["readChunk", "write", "closeWrite", "read"]) {
  test(`sendStream closes after ${failure} fails without claiming success`, async () => {
    const f = fixture(failure);
    await assert.rejects(f.run, (err) => err === f.error);
    assert.equal(f.calls.abort, 1);
    assert.equal(f.calls.close, 0);
    assert.equal(f.state.tcTest.sendDone, false);
    assert.equal(f.state.tcTest.sentBytes, 0);
    assert.doesNotMatch(f.progress.textContent, /^sent /);
  });
}

test("sendStream closes once and reports bytes after successful EOF", async () => {
  const f = fixture(null);
  await f.run();
  assert.deepEqual(f.calls, { close: 1, abort: 0, write: 1, closeWrite: 1, read: 1 });
  assert.equal(f.state.tcTest.sendDone, true);
  assert.equal(f.state.tcTest.sentBytes, 3);
  assert.equal(f.progress.textContent, "sent 3 bytes");
});

test("sendStream preserves dial failure without accessing a missing connection", async () => {
  const f = fixture("dial");
  await assert.rejects(f.run, (err) => err === f.error);
  assert.deepEqual(f.calls, { close: 0, abort: 0, write: 0, closeWrite: 0, read: 0 });
  assert.equal(f.state.tcTest.sendDone, false);
});

test("a failed retry cannot retain a previous transfer's success", async () => {
  const f = fixture("dial");
  f.state.tcTest.sendDone = true;
  f.state.tcTest.sentBytes = 123;
  f.progress.textContent = "sent 123 bytes";
  await assert.rejects(f.run, (err) => err === f.error);
  assert.equal(f.state.tcTest.sendDone, false);
  assert.equal(f.state.tcTest.sentBytes, 0);
  assert.equal(f.progress.textContent, "");
});

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

const pending = Symbol("pending");
const settledWithin = (promise) =>
  Promise.race([promise.then(() => "settled", () => "settled"),
    new Promise((resolve) => setTimeout(() => resolve(pending), 20))]);

for (const failure of [null, "write"]) {
  test(`sendStream waits for ${failure ? "abort" : "close"} teardown before finishing`, async () => {
    const teardown = deferred();
    const f = fixture(failure, teardown);
    const sending = f.run();
    sending.catch(() => {});
    assert.equal(await settledWithin(sending), pending);
    assert.equal(f.state.tcTest.sendDone, false);
    teardown.resolve();
    if (failure) {
      await assert.rejects(sending, (err) => err === f.error);
    } else {
      await sending;
      assert.equal(f.state.tcTest.sendDone, true);
    }
  });
}

test("a teardown failure does not replace the transfer error", async () => {
  const teardown = deferred();
  const f = fixture("read", teardown);
  teardown.reject(new Error("teardown failed"));
  await assert.rejects(f.run, (err) => err === f.error);
  assert.equal(f.calls.abort, 1);
});

// Exercise the actual receive-file click handler and its connection/writer lifetime.
const receiveStart = source.indexOf("function onConnection(");
const receiveEnd = source.indexOf("async function receiveText(", receiveStart);
assert.ok(receiveStart >= 0 && receiveEnd > receiveStart);
const makeReceiveConnection = new Function(
  "params", "document", "$", "showSaveFilePicker", "window",
  `${source.slice(receiveStart, receiveEnd)}\nreturn onConnection;`,
);

function receiveFixture({ failure, abortFailure, closeFailure, closeGate, abortGate } = {}) {
  const calls = { picker: 0, create: 0, read: 0, write: 0, commit: 0, abort: 0, close: 0 };
  const state = { tcTest: { errors: [] } };
  const error = new Error(`fixture ${failure} failure`);
  const abortError = new Error("fixture abort failure");
  const closeError = new Error("fixture connection close failure");
  const stored = [];
  let staged = [];
  let writerLocked = false;
  const writer = {
    async write(chunk) {
      calls.write++;
      if (failure === "write" && calls.write === 2) throw error;
      staged.push(...chunk);
    },
    async close() {
      calls.commit++;
      if (failure === "commit") throw error;
      stored.push(...staged);
      writerLocked = false;
      staged = [];
    },
    async abort() {
      calls.abort++;
      if (abortGate) await abortGate.promise;
      if (abortFailure) throw abortError;
      staged = [];
      writerLocked = false;
    },
  };
  const conn = {
    async read() {
      calls.read++;
      if (calls.read === 1) return Uint8Array.of(1, 2);
      if (calls.read === 2) {
        if (failure === "read") throw error;
        return Uint8Array.of(3);
      }
      return null;
    },
    close() {
      calls.close++;
      const p = (async () => {
        if (closeGate) await closeGate.promise;
        if (closeFailure) throw closeError;
      })();
      // Observe this in the fixture too; an old handler can ignore the return
      // value and should fail state assertions rather than poison other tests.
      p.catch(() => {});
      return p;
    },
  };
  function element() {
    return { children: [], textContent: "", disabled: false,
      append(...children) { this.children.push(...children); } };
  }
  const incoming = element();
  const onConnection = makeReceiveConnection(
    new URLSearchParams(), { createElement: element }, () => incoming,
    async () => {
      calls.picker++;
      if (failure === "picker") throw error;
      return { async createWritable() {
        calls.create++;
        if (failure === "create") throw error;
        writerLocked = true;
        return writer;
      } };
    }, state,
  );
  onConnection(conn);
  const [btn, , textBtn, , progress] = incoming.children[0].children;
  return { calls, state, error, abortError, closeError, stored,
    get stagedBytes() { return staged; }, get writerLocked() { return writerLocked; },
    btn, textBtn, progress, run: () => btn.onclick() };
}

for (const failure of ["picker", "create", "read", "write", "commit"]) {
  test(`receive file releases resources after ${failure} fails`, async () => {
    const f = receiveFixture({ failure });
    await f.run();
    assert.equal(f.btn.disabled, true);
    assert.equal(f.textBtn.disabled, true);
    assert.equal(f.calls.close, 1);
    assert.equal(f.calls.abort, ["read", "write", "commit"].includes(failure) ? 1 : 0);
    assert.equal(f.writerLocked, false);
    assert.deepEqual(f.stagedBytes, []);
    assert.deepEqual(f.stored, []);
    assert.equal(f.progress.textContent, "failed: " + f.error.message);
    assert.deepEqual(f.state.tcTest.errors, [String(f.error)]);
  });
}

test("receive success commits the full file and closes once without abort", async () => {
  const f = receiveFixture();
  await f.run();
  assert.deepEqual(f.stored, [1, 2, 3]);
  assert.deepEqual(f.stagedBytes, []);
  assert.equal(f.calls.commit, 1);
  assert.equal(f.calls.abort, 0);
  assert.equal(f.calls.close, 1);
  assert.equal(f.writerLocked, false);
  assert.equal(f.progress.textContent, "done, 3 bytes");
  assert.deepEqual(f.state.tcTest.errors, []);
});

test("receive success waits for asynchronous connection close", async () => {
  const closeGate = deferred();
  const f = receiveFixture({ closeGate });
  const running = f.run();
  assert.equal(await settledWithin(running), pending);
  assert.doesNotMatch(f.progress.textContent, /^done,/);
  closeGate.resolve();
  await running;
  assert.deepEqual(f.stored, [1, 2, 3]);
  assert.equal(f.progress.textContent, "done, 3 bytes");
});

test("receive failure aborts staged write and closes connection independently", async () => {
  const abortGate = deferred();
  const closeGate = deferred();
  const f = receiveFixture({ failure: "read", abortGate, closeGate });
  const running = f.run();
  assert.equal(await settledWithin(running), pending);
  assert.equal(f.calls.abort, 1);
  assert.equal(f.calls.close, 1);
  abortGate.resolve();
  assert.equal(await settledWithin(running), pending);
  closeGate.resolve();
  await running;
  assert.equal(f.writerLocked, false);
  assert.deepEqual(f.stored, []);
  assert.equal(f.progress.textContent, "failed: " + f.error.message);
});

test("receive reports cleanup failures without replacing the original file error", async () => {
  const f = receiveFixture({ failure: "read", abortFailure: true, closeFailure: true });
  await f.run();
  assert.equal(f.calls.abort, 1);
  assert.equal(f.calls.close, 1);
  assert.equal(f.progress.textContent, "failed: " + f.error.message);
  assert.ok(f.state.tcTest.errors.includes(String(f.error)));
  assert.ok(f.state.tcTest.errors.includes(String(f.abortError)));
  assert.ok(f.state.tcTest.errors.includes(String(f.closeError)));
  assert.deepEqual(f.stored, []);
});

test("connection close failure after commit does not abort or claim the saved file was lost", async () => {
  const f = receiveFixture({ closeFailure: true });
  await f.run();
  assert.deepEqual(f.stored, [1, 2, 3]);
  assert.equal(f.calls.abort, 0);
  assert.equal(f.calls.commit, 1);
  assert.equal(f.calls.close, 1);
  assert.equal(f.progress.textContent, "saved 3 bytes; connection cleanup failed");
  assert.deepEqual(f.state.tcTest.errors, [String(f.closeError)]);
});

// Exercise the actual receiveText function; independent whole-module tests
// cover the UI handler separately. Synthetic connection and DOM only.
const textStart = source.indexOf("async function receiveText(");
const textEnd = source.indexOf("\nasync function hashSink(", textStart);
assert.ok(textStart >= 0 && textEnd > textStart);
const makeReceiveText = new Function("document", "navigator", "window",
  `${source.slice(textStart, textEnd)}\nreturn receiveText;`);

function textFixture({ chunks = [Uint8Array.of(65), Uint8Array.of(66)], readError,
  failRead = false, closeError, failClose = false, syncClose = false, gate,
  failRender = false } = {}) {
  const state = { tcTest: { errors: [] } };
  const progress = { textContent: "" };
  const li = { children: [], append(...nodes) { this.children.push(...nodes); } };
  const clipboard = [];
  let readCount = 0, closeCount = 0;
  const receive = makeReceiveText({
    createElement(tag) { if (failRender && tag === "code") throw Error("render fixture"); return { tag }; },
  }, { clipboard: { writeText(text) { clipboard.push(text); } } }, state);
  const conn = {
    async read() {
      if (failRead && readCount === 1) throw readError;
      return chunks[readCount++] ?? null;
    },
    close() {
      closeCount++;
      if (gate) return gate.promise;
      if (failClose) {
        if (syncClose) throw closeError;
        const rejection = Promise.reject(closeError);
        rejection.catch(() => {}); // permit safe execution against the old source
        return rejection;
      }
    },
  };
  return { run: () => receive(conn, li, progress), state, progress, li, clipboard,
    closeCount: () => closeCount };
}

for (const failRead of [false, true]) {
  test(`receiveText waits for close before reporting ${failRead ? "failure" : "completion"}`, async () => {
    const gate = deferred();
    const f = textFixture({ gate, failRead, readError: Error("read fixture") });
    const running = f.run();
    const early = await settledWithin(running);
    gate.resolve(); await running;
    assert.equal(early, pending);
    assert.equal(f.closeCount(), 1);
    assert.equal(f.progress.textContent, failRead ? "failed: read fixture" : "done, 2 bytes");
    assert.equal(f.li.children.length, failRead ? 0 : 2);
  });
}

for (const syncClose of [false, true]) {
  test(`completed receiveText remains copyable after ${syncClose ? "synchronous" : "asynchronous"} close error`, async () => {
    const f = textFixture({ failClose: true, syncClose, closeError: Error("close fixture") });
    await f.run();
    assert.equal(f.closeCount(), 1);
    assert.equal(f.progress.textContent, "done, 2 bytes (connection cleanup failed)");
    assert.equal(f.li.children[0].textContent, "AB");
    f.li.children[1].onclick();
    assert.deepEqual(f.clipboard, ["AB"]);
    assert.ok(f.state.tcTest.errors.some(e => e.includes("close fixture")));
  });
  test(`receiveText preserves the read error despite ${syncClose ? "synchronous" : "asynchronous"} close error`, async () => {
    const f = textFixture({ failRead: true, readError: Error("read fixture"),
      failClose: true, syncClose, closeError: Error("close fixture") });
    await f.run();
    assert.equal(f.closeCount(), 1);
    assert.equal(f.progress.textContent, "failed: read fixture");
    assert.equal(f.li.children.length, 0);
    for (const error of ["read fixture", "close fixture"])
      assert.ok(f.state.tcTest.errors.some(e => e.includes(error)));
  });
}

test("receiveText does not call a terminal close twice after render failure", async () => {
  const f = textFixture({ failRender: true });
  await f.run();
  assert.equal(f.closeCount(), 1);
  assert.equal(f.progress.textContent, "failed: render fixture");
  assert.equal(f.li.children.length, 0);
});

for (const readError of [null, "plain read failure"]) {
  test(`receiveText reports non-Error read rejection (${String(readError)})`, async () => {
    const f = textFixture({ failRead: true, readError });
    await f.run();
    assert.equal(f.closeCount(), 1);
    assert.equal(f.progress.textContent, "failed: " + String(readError));
  });
}

test("receiveText preserves empty, split BOM, malformed and multibyte UTF-8", async () => {
  const bytes = Uint8Array.of(0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, 0xf0, 0x9f, 0xa6, 0x8a, 0xe2, 0x82);
  for (const chunks of [[], [bytes], Array.from(bytes, byte => Uint8Array.of(byte))]) {
    const f = textFixture({ chunks });
    await f.run();
    assert.equal(f.closeCount(), 1);
    assert.equal(f.progress.textContent, `done, ${chunks.reduce((n, c) => n + c.length, 0)} bytes`);
    assert.equal(f.li.children[0].textContent,
      new TextDecoder().decode(chunks.length ? bytes : new Uint8Array()));
  }
});
