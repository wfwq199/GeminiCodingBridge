const el = id => document.getElementById(id);
const fileDigests = new Map();
const transientStatuses = new Set([408, 429, 503]);
const maxRetries = 3;
let files = [], policy, transfer;
async function request(path, options) {
  try {
    const reply = await fetch(path, {...options, signal:transfer?.signal});
    if (!reply.ok) {
      const error = await reply.json().catch(() => ({}));
      throw Object.assign(Error(error.error || "HTTP " + reply.status), {
        status:reply.status, code:error.code, path,
        transient: transientStatuses.has(reply.status), retryAfter: reply.headers.get("Retry-After"),
      });
    }
    return await reply.json();
  } catch (error) {
    if (error instanceof TypeError) throw Object.assign(Error("网络连接中断"), {transient:true});
    throw error;
  }
}
async function retry(operation) {
  for (let attempt=0; ; attempt++) {
    try {
      return await operation(attempt);
    } catch (error) {
      if (!error.transient || attempt === maxRetries) throw error;
      const after = error.retryAfter;
      const delay = /^\d+$/.test(after) ? Number(after)*1000 : Date.parse(after) - Date.now();
      const wait = Math.max(500*2**attempt, delay || 0);
      if (wait > 30000) throw Error(error.message + "，请等待至少 " + Math.ceil(wait/1000) + " 秒后重试");
      el("message").textContent = error.message + "，正在自动重试（" + (attempt+1) + "/" + maxRetries + "）";
      await new Promise(resolve => {
        const timer = setTimeout(resolve, wait);
        if (transfer) transfer.signal.onabort = () => { clearTimeout(timer); resolve(); };
      });
      transfer?.signal.throwIfAborted();
    }
  }
}
function select(list) {
  if (!policy || transfer || el("files").disabled || !list.length) return;
  fileDigests.clear();
  files = Array.from(list).sort((a,b) => a.name.localeCompare(b.name));
  render(files);
  el("files").value = "";
  if (files.length > 128 || files.some(f => f.size > policy.file_limit) ||
      files.reduce((n,f)=>n+f.size,0) > policy.batch_limit)
    return notice("所选文件超出页面标明的数量或大小限制，请减少后重新选择。");
  if (new Set(files.map(f => f.name.toLowerCase())).size !== files.length)
    return notice("同一批次的文件不能重名，请改名后重新选择。");
  return start();
}
function render(list) {
  el("items").replaceChildren();
  for (const file of list) {
    const item = document.createElement("li"), bar = document.createElement("progress");
    item.append(document.createTextNode(file.name + " · " + file.size.toLocaleString() + " B"),bar);
    bar.max = file.size || 1; bar.value = file.done ? bar.max : (file.offset || 0); el("items").append(item);
  }
}
el("files").onchange = e => select(e.target.files);
el("drop").ondragover = e => e.preventDefault();
el("drop").ondrop = e => { e.preventDefault(); return select(e.dataTransfer.files); };
function notice(message, retryable=false) {
  el("message").textContent = message;
  el("submit").hidden = !retryable;
  el("submit").textContent = "继续上传";
}
function complete() {
  el("files").disabled = true;
  el("drop").hidden = true;
  notice("上传完成，所有文件已校验。若 Gemini 尚未继续，请在原对话发送“已上传，继续”。");
}
function failed(err) {
  if (err.name === "AbortError") return notice("上传已暂停。继续时会核对已确认的进度。", true);
  if (err.status === 404) {
    el("files").disabled = true;
    el("drop").hidden = true;
    el("target").textContent = "上传链接已失效或不可用";
    return notice("请回到 Gemini 原对话获取新的上传链接。");
  }
  if (err.status === 409 && err.path === "manifest")
    return notice("此链接已有另一批文件（409）。请选择原批次的相同文件续传，或为新批次获取新链接。");
  if (err.status === 413)
    return notice("请求或批次超出限制（413）。请核对文件大小、服务器配额和代理请求上限。", true);
  if (err.status === 507) return notice("服务器空间不足或存储暂不可用（507）。恢复后可在本页继续。", true);
  if (err.status === 409) return notice("服务端进度已改变，继续上传时会同步进度。", true);
  if (err.code === "path_denied" || err.code === "invalid_arguments")
    return notice("文件名或清单无效，请检查文件名后重新选择。");
  if (err.code === "upload_digest") {
    fileDigests.delete(files[Number(err.path.split("/")[1])]);
    return notice("重试时按服务端进度续传。分块校验失败会重传该块，整文件校验失败会从头上传该文件。其他文件的进度保留。", true);
  }
  notice(err.message + (files.length ? "。可在本页重试，按服务端进度续传。" : "。请重试连接。"), true);
}
async function start() {
  transfer = new AbortController();
  el("files").disabled = true;
  el("submit").hidden = false;
  el("submit").textContent = "暂停上传";
  try {
    const manifest = [];
    for (const file of files) {
      if (!fileDigests.has(file)) {
        el("message").textContent = "正在计算 SHA-256 · " + file.name;
        const digest = sha256.create();
        for (let i=0; i<file.size; i+=policy.chunk_bytes) {
          transfer.signal.throwIfAborted();
          digest.update(await file.slice(i,i+policy.chunk_bytes).arrayBuffer());
        }
        fileDigests.set(file, digest.hex());
      }
      manifest.push({name:file.name,size:file.size,sha:fileDigests.get(file)});
    }
    await retry(() => request("manifest",{method:"POST",body:JSON.stringify(manifest),headers:{"Content-Type":"application/json"}}));
    const state = await retry(() => request("status"));
    for (const item of state.files) {
      const file = files[item.idx], bar = el("items").children[item.idx].querySelector("progress");
      bar.value = item.offset;
      for (let offset=item.offset; offset<file.size;) {
        el("message").textContent = "正在上传 · " + file.name;
        const chunk = file.slice(offset,offset+policy.chunk_bytes);
        const digest = sha256(await chunk.arrayBuffer());
        offset = await retry(async attempt => {
          if (attempt) {
            const saved = (await request("status")).files.find(entry => entry.idx === item.idx);
            if (!saved || saved.offset < offset || saved.offset > file.size) throw Error("服务端上传进度已改变");
            if (saved.offset > offset) return saved.offset;
          }
          try {
            await request("chunk/"+item.idx+"/"+offset,{method:"PUT",body:chunk,headers:{"X-Chunk-SHA256":digest}});
          } catch (err) {
            if (err.status === 409 && !attempt) err.transient = true;
            throw err;
          }
          return offset + chunk.size;
        });
        bar.value = offset;
      }
      bar.value = bar.max;
    }
    const final = await retry(() => request("status"));
    if (!["ready","imported"].includes(final.state)) throw Error("文件尚未全部校验，请重试");
    complete();
  } catch (err) {
    el("files").disabled = false;
    failed(err);
  } finally { transfer = null; }
}
el("submit").onclick = () => {
  if (transfer) return transfer.abort();
  return policy ? start() : connect();
};
async function connect() {
  el("submit").hidden = true;
  try {
    policy = await retry(() => request("status"));
    el("target").textContent = "上传到项目 " + policy.project;
    el("limits").textContent = "每批最多 128 个文件，每个文件最多 " + policy.file_limit/1048576 +
      " MiB，合计最多 " + policy.batch_limit/1048576 + " MiB。";
    render(policy.files);
    if (["imported","ready"].includes(policy.state)) return complete();
    el("files").disabled = false;
    el("message").textContent = policy.state === "receiving" ? "选择原批次的相同文件即可续传。" : "";
  } catch (err) {
    failed(err);
    el("submit").textContent = "重试连接";
  }
}
connect();
