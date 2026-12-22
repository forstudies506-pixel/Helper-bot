// Everything here runs in the visitor's browser. The only thing it downloads is the AI model itself;
// questions, findings and answers are never sent anywhere.
const enc = new TextEncoder(), dec = new TextDecoder();
let tools = null, engine = null, loaded = null, stop = null;

async function getTools() {
  if (tools) return tools;
  const { instance } = await WebAssembly.instantiateStreaming(fetch('/static/device.wasm'), {});
  return (tools = instance.exports);
}

// JSON in, JSON out, through the same Rust code the server uses.
async function run(input) {
  const t = await getTools(), bytes = enc.encode(JSON.stringify(input));
  const p = t.alloc(bytes.length);
  new Uint8Array(t.memory.buffer, p, bytes.length).set(bytes);
  const r = BigInt.asUintN(64, t.call(p, bytes.length)), at = Number(r & 0xffffffffn), n = Number(r >> 32n);
  const out = JSON.parse(dec.decode(new Uint8Array(t.memory.buffer, at, n)));
  t.free(at, n);
  return out;
}

async function sha256(blobs, onProgress) {
  const t = await getTools(), h = t.sha_new(), size = 4 << 20, total = blobs.reduce((a, b) => a + b.size, 0);
  const p = t.alloc(size);
  let done = 0;
  for (const b of blobs) {
    for (let i = 0; i < b.size; i += size) {
      const part = new Uint8Array(await b.slice(i, i + size).arrayBuffer());
      new Uint8Array(t.memory.buffer, p, part.length).set(part);
      t.sha_add(h, p, part.length);
      done += part.length;
      onProgress(done / total);
    }
  }
  t.sha_end(h, p);
  const hex = [...new Uint8Array(t.memory.buffer, p, 32)].map((x) => x.toString(16).padStart(2, '0')).join('');
  t.free(p, size);
  return hex;
}

async function getEngine() {
  if (engine) return engine;
  const { Wllama, LoggerWithoutDebug } = await import('/static/wllama.js');
  engine = new Wllama({ default: '/static/wllama.wasm' }, { suppressNativeLog: true, logger: LoggerWithoutDebug, allowOffline: true });
  // For Safari and older browsers. Without this line the engine would fetch it from somebody else's server.
  engine.setCompat({ wasm: '/static/wllama-compat.wasm' });
  return engine;
}

const saved = async (e, m) => (await e.modelManager.getModels()).find((x) => x.url === m.url);

export const Device = {
  // Pick the better model where it fits. Browsers report at most 8 GB of memory, and some report nothing.
  choose(models) {
    const mem = navigator.deviceMemory || 8, phone = /Mobi|Android/i.test(navigator.userAgent);
    const fits = models.filter((m) => m.memory_gb <= mem && !(phone && m.bytes > 7e8) && (navigator.gpu || m.bytes < 7e8));
    return fits[0] || null;
  },
  supported: () => typeof WebAssembly === 'object' && !!(navigator.storage && navigator.storage.getDirectory),
  async has(m) { try { return !!(await saved(await getEngine(), m)); } catch { return false; } },
  ready: () => !!loaded,
  cancel() { if (stop) stop.abort(); },

  async start(m, onStep) {
    const e = await getEngine();
    if (loaded === m.url) return;
    let file = await saved(e, m);
    if (!file) {
      const room = await navigator.storage.estimate().catch(() => ({}));
      if (room.quota && room.quota - room.usage < m.bytes * 1.05) throw new Error('This browser doesn’t have enough free space for the AI.');
      stop = new AbortController();
      try {
        file = await e.modelManager.downloadModel(m.url, { signal: stop.signal, progressCallback: ({ loaded: a, total: b }) => onStep('download', a / (b || m.bytes)) });
      } finally { stop = null; }
      if (m.sha256 && (await sha256(await file.open(), (x) => onStep('check', x))) !== m.sha256) {
        await file.remove();
        throw new Error('The download doesn’t match the published file, so it was deleted. Try again.');
      }
    }
    onStep('load', 0);
    await e.loadModel(file, { n_ctx: 4096, n_parallel: 1 });
    loaded = m.url;
  },

  async remove(m) {
    const e = await getEngine(), file = await saved(e, m);
    if (loaded) { await e.exit(); engine = null; loaded = null; }
    if (file) await file.remove();
  },

  // The scan's own answer goes to `onAnswer` at once. The AI may then add an explanation; if that
  // strays from the scan, it isn't shown.
  async ask(result, question, history, onAnswer) {
    const base = { result, question, history }, p = await run({ op: 'prepare', ...base });
    const a = { question: p.question, masked: p.masked, text: p.text };
    if (!loaded || !p.messages) return a;
    onAnswer(a);
    for (let i = 0; i < 2; i++) {
      let text = '';
      try {
        const r = await engine.createChatCompletion({ messages: p.messages, max_tokens: 160, temperature: i ? 0.5 : 0.1, top_p: 0.8, top_k: 20, stream: true, chat_template_kwargs: { enable_thinking: false } });
        for await (const c of r) text += c.choices[0]?.delta?.content || '';
      } catch (err) {
        console.warn('device AI', err.message);
        return { ...a, note: 'The AI on this device stopped working.' };
      }
      // Cut off mid-sentence by the length limit: keep the whole sentences.
      if (!/[.!?]["”')]?\s*$/.test(text)) text = text.slice(0, Math.max(text.lastIndexOf('. '), text.lastIndexOf('! '), text.lastIndexOf('? ')) + 1);
      const c = await run({ op: 'check', ...base, reply: text });
      Device.log.push({ question: p.question, reply: text, bad: c.bad });
      if (!c.bad.length) return { ...a, words: c.text };
    }
    return { ...a, note: 'The AI’s explanation didn’t match your scan, so it isn’t shown.' };
  },
  log: [], // this visit only, for tuning
};
