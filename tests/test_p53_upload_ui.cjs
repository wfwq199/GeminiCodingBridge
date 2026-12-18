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
    sha256: digest, fetch, TypeError, setTimeout: (done, delay) => { delays.push(delay); queueMicrotask(done); },
  });
  await new Promise(setImmediate);
  return {calls, delays, manifests, get hashes() { return hashes; },
    message: () => get("message").textContent,
    select(text) {
      const file = new Blob([text]);
      Object.defineProperty(file, "name", {value: "data.csv"});
      get("files").onchange({target: {files: [file]}});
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
  app.select("abcdef");
  await app.start();
  assert.match(app.message(), /所有文件已校验/);
  assert.deepEqual(app.calls.filter(route => route.startsWith("chunk/")),
    ["chunk/0/0", "chunk/0/2", "chunk/0/2", "chunk/0/4"]);
  assert.deepEqual(app.delays, [2000, 500, 1000]);
});

test("stops after bounded failures and reuses the digest until the selection changes", async () => {
  const app = await upload((route, attempt, _commit, reply) => {
    if (route === "chunk/0/0" && attempt <= 4) return reply({}, 503);
    if (route === "manifest" && attempt === 3) return reply({}, 409);
  });
  app.select("abcdef");
  await app.start();
  assert.match(app.message(), /重试/);
  assert.equal(app.calls.filter(route => route === "chunk/0/0").length, 4);
  await app.start();
  assert.match(app.message(), /所有文件已校验/);
  assert.equal(app.hashes, 1);
  app.select("ghijkl");
  await app.start();
  assert.equal(app.hashes, 2);
  assert.equal(app.manifests.at(-1)[0].sha, sha("ghijkl"));
  assert.match(app.message(), /409/);
});
