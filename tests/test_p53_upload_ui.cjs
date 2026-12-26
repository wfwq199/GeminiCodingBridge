const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.join(__dirname, "../gcb/upload_ui/upload.js"), "utf8");
const sha = data => crypto.createHash("sha256").update(Buffer.from(data)).digest("hex");

function element() {
  return {
    children: [], textContent: "", disabled: false,
    replaceChildren() { this.children = []; },
    append(...children) { this.children.push(...children); },
    querySelector() { return this.children[1]; },
  };
}

async function upload(intake) {
  const nodes = new Map();
  const calls = [], delays = [], manifests = [];
  let hashes = 0, offset = 0, size = 0;
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, element());
    return nodes.get(id);
  };
  const digest = Object.assign(sha, {create() {
    hashes++;
    const hash = crypto.createHash("sha256");
    return {update: data => hash.update(Buffer.from(data)), hex: () => hash.digest("hex")};
  }});
  const reply = (data, status = 200, retryAfter = null) => ({
    ok: status === 200, status, json: async () => data, headers: {get: () => retryAfter},
  });
  async function fetch(route, options) {
    calls.push(route);
    const attempt = calls.filter(call => call === route).length;
    if (route === "manifest") manifests.push(JSON.parse(options.body));
    const seen = intake(route, attempt, newOffset => { offset = newOffset; }, reply);
    if (seen) return seen;
    if (route === "manifest") size = manifests.at(-1)[0].size;
    if (route.startsWith("chunk/")) offset = Number(route.split("/").at(-1)) + options.body.size;
    if (route === "status") return reply({chunk_bytes: 2, file_limit: 32, batch_limit: 64,
      files: size ? [{idx: 0, offset, size}] : [], state: offset === size && size ? "ready" : "receiving"});
    return reply({ok: true});
  }
  vm.runInNewContext(script, {
    document: {getElementById: get, createElement: element, createTextNode: text => text},
    sha256: digest, fetch, TypeError, AbortController, clearTimeout, setTimeout: (done, delay) => { delays.push(delay); queueMicrotask(done); },
  });
  await new Promise(setImmediate);
  return {calls, delays, manifests, get hashes() { return hashes; },
    message: () => get("message").textContent,
    get,
    select(text, drop=false) {
      const file = new Blob([text]);
      Object.defineProperty(file, "name", {value: "data.csv"});
      if (drop) return get("drop").ondrop({preventDefault(){}, dataTransfer: {files: [file]}});
      return get("files").onchange({target: {files: [file]}});
    },
    start: () => get("submit").onclick(),
  };
}

test("backs off, honors Retry-After, and resumes at the committed offset", async () => {
  const app = await upload((route, attempt, commit, reply) => {
    if (route === "manifest" && attempt === 1) return reply({}, 503, "2");
    if (route === "chunk/0/0" && attempt === 1) {
      commit(2);
      throw new TypeError("connection interrupted after commit");
    }
    if (route === "chunk/0/2" && attempt === 1) return reply({}, 429, "1");
  });
  await app.select("abcdef");
  assert.match(app.message(), /所有文件已校验/);
  assert.deepEqual(app.calls.filter(route => route.startsWith("chunk/")),
    ["chunk/0/0", "chunk/0/2", "chunk/0/2", "chunk/0/4"]);
  assert.deepEqual(app.delays, [2000, 500, 1000]);
});

test("stops after bounded failures and reuses the digest until the selection changes", async () => {
  const app = await upload((route, attempt, _commit, reply) => {
    if (route === "chunk/0/0" && attempt <= 4) return reply({}, 503);
  });
  await app.select("abcdef", true);
  assert.match(app.message(), /重试/);
  assert.equal(app.calls.filter(route => route === "chunk/0/0").length, 4);
  await app.start();
  assert.match(app.message(), /所有文件已校验/);
  assert.equal(app.hashes, 1);
  assert.equal(app.get("submit").hidden, true);
});

test("changing a failed selection recomputes the digest, manifest conflicts need the original batch", async () => {
  const app = await upload((route, _attempt, _commit, reply) => {
    if (route === "manifest") return reply({}, 409);
  });
  await app.select("abcdef");
  await app.select("ghijkl");
  assert.equal(app.hashes, 2);
  assert.equal(app.manifests.at(-1)[0].sha, sha("ghijkl"));
  assert.match(app.message(), /409.*原批次/);
  assert.equal(app.get("submit").hidden, true);
});

test("initial expiry and upload failures offer the relevant recovery", async () => {
  const expired = await upload((_route, _attempt, _commit, reply) => reply({}, 404));
  assert.match(expired.message(), /新.*链接/);
  assert.doesNotMatch(expired.message(), /刷新|重选|重试/);
  assert.equal(expired.get("files").disabled, true);
  for (const [status, hint] of [[404,/新.*链接/], [413,/限制/], [507,/空间/]]) {
    const app = await upload((route, _attempt, _commit, reply) => {
      if (route === "manifest") return reply({}, status);
    });
    await app.select("abc");
    assert.match(app.message(), hint);
    assert.doesNotMatch(app.message(), /重新选择|重选/);
    assert.equal(app.get("submit").hidden, status === 404);
  }
});

test("whole-file failure follows the reset offset and skips other completed files", async () => {
  const app = await upload((route, attempt, _commit, reply) => {
    if (route === "status" && attempt > 1)
      return reply({files:[{idx:0,offset:attempt===2 ? 0 : 2,size:2},
        {idx:1,offset:attempt===4 ? 4 : 0,size:4}], state:attempt===4 ? "ready" : "receiving"});
    if (route === "chunk/1/2" && attempt === 1) return reply({code:"upload_digest"}, 422);
  });
  const files = ["ab", "cdef"].map((data,i) => Object.assign(new Blob([data]), {name:i+".csv"}));
  await app.get("files").onchange({target:{files}});
  assert.match(app.message(), /整文件.*从头.*其他文件/);
  await app.start();
  assert.deepEqual(app.calls.filter(route => route.startsWith("chunk/")),
    ["chunk/0/0", "chunk/1/0", "chunk/1/2", "chunk/1/0", "chunk/1/2"]);
  assert.equal(app.hashes, 3);
  assert.match(app.message(), /所有文件已校验/);
});

test("a chunk conflict checks the stored offset before sending more data", async () => {
  const app = await upload((route, attempt, commit, reply) => {
    if (route === "chunk/0/0" && attempt === 1) {
      commit(2);
      return reply({}, 409);
    }
  });
  await app.select("abcd");
  assert.deepEqual(app.calls.filter(route => route.startsWith("chunk/")), ["chunk/0/0", "chunk/0/2"]);
  assert.match(app.message(), /所有文件已校验/);
});

test("pausing during hashing stops before upload, resume needs no new selection", async () => {
  const app = await upload(() => {});
  const started = app.select("multiple chunks");
  app.start();
  await started;
  assert.match(app.message(), /暂停/);
  assert.equal(app.manifests.length, 0);
  await app.start();
  assert.match(app.message(), /所有文件已校验/);
});

test("invalid batches do not start network intake", async () => {
  const app = await upload(() => {});
  await app.select("x".repeat(33));
  assert.match(app.message(), /大小/);
  await app.get("files").onchange({target: {files:[{name:"one",size:0},{name:"ONE",size:0}]}});
  assert.match(app.message(), /重名/);
  assert.deepEqual(app.calls, ["status"]);
  assert.equal(app.hashes, 0);
});
