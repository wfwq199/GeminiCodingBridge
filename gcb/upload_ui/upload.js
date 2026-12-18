const el = id => document.getElementById(id);
const fileDigests = new Map();
const transientStatuses = new Set([408, 429, 503]);
const maxRetries = 3;
let files = [], policy, busy = false;
async function request(path, options) {
  try {
    const reply = await fetch(path, options);
    if (!reply.ok) {
      const error = await reply.json().catch(() => ({}));
      throw Object.assign(Error(error.error || "HTTP " + reply.status), {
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
      await new Promise(resolve => setTimeout(resolve, wait));
    }
  }
}
function select(list) {
  if (busy) return;
  fileDigests.clear();
  files = Array.from(list).sort((a,b) => a.name.localeCompare(b.name));
  render(files);
  el("submit").disabled = !files.length || !policy;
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
el("drop").ondrop = e => { e.preventDefault(); select(e.dataTransfer.files); };
function complete() {
  el("message").textContent = "上传完成，所有文件已校验。若 Gemini 尚未继续，请在原对话发送“已上传，继续”。";
  el("submit").disabled = true;
}
async function start() {
  busy = true;
  el("submit").disabled = true;
  try {
    if (files.some(f => f.size > policy.file_limit) || files.reduce((n,f)=>n+f.size,0)>policy.batch_limit)
      throw Error("所选文件超过容量限制");
    const manifest = [];
    for (const file of files) {
      if (!fileDigests.has(file)) {
        el("message").textContent = "正在计算 SHA-256 · " + file.name;
        const digest = sha256.create();
        for (let i=0; i<file.size; i+=policy.chunk_bytes)
          digest.update(await file.slice(i,i+policy.chunk_bytes).arrayBuffer());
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
          await request("chunk/"+item.idx+"/"+offset,{method:"PUT",body:chunk,headers:{"X-Chunk-SHA256":digest}});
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
    el("message").textContent = err.message + "。可重新选择相同文件并重试，已确认的分块将被保留。";
    el("submit").textContent = "重试上传"; el("submit").disabled = false;
  } finally { busy = false; }
}
el("submit").onclick = start;
retry(() => request("status")).then(s => {
  policy=s;
  if (s.files.length && !files.length) render(s.files);
  el("limits").textContent = "每个文件最多 "+s.file_limit/1048576+" MiB，每批最多 "+s.batch_limit/1048576+" MiB。";
  if (["imported","ready"].includes(s.state)) complete();
  else {
    if (s.state==="receiving") el("message").textContent="已有上传记录。选择原批次的相同文件即可续传。";
    if (files.length) el("submit").disabled=false;
  }
}).catch(e => { el("message").textContent=e.message + "。可刷新页面重试。"; });
