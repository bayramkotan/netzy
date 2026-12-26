// The engine in WebAssembly and the Lab class, the same in Node and in a browser.
const enc = new TextEncoder();
const dec = new TextDecoder();

export class NetzyError extends Error {}

/** Starts the engine. `host` answers what the command line asks for (files, keys); a library needs none. */
export function start(module, host = () => null) {
  const wasm = new WebAssembly.Instance(module, {
    netzy: {
      host: (ptr, len) => give(JSON.stringify(host(JSON.parse(text(ptr, len))) ?? null), true),
    },
  }).exports;
  const bytes = (ptr, len) => new Uint8Array(wasm.memory.buffer, ptr, len);
  const text = (ptr, len) => dec.decode(bytes(ptr, len));
  // With `head`, four bytes of length come first.
  function give(s, head = false) {
    const b = enc.encode(s);
    const n = head ? 4 : 0;
    const ptr = wasm.nz_alloc(b.length + n);
    if (head) new DataView(wasm.memory.buffer).setUint32(ptr, b.length, true);
    bytes(ptr + n, b.length).set(b);
    return head ? ptr : [ptr, b.length];
  }
  return {
    create: () => wasm.nz_new(),
    drop: (e) => wasm.nz_drop(e),
    call(e, request) {
      const [q, n] = give(JSON.stringify(request));
      const ptr = wasm.nz_call(e, q, n);
      const len = new DataView(wasm.memory.buffer).getUint32(ptr, true);
      const answer = JSON.parse(text(ptr + 4, len));
      wasm.nz_free(ptr, len + 4);
      return answer;
    },
    cli: (args) => wasm.nz_cli(...give(JSON.stringify(args))),
  };
}

export function labClass(engine) {
  const old = new FinalizationRegistry((e) => engine.drop(e));
  return class Lab {
    #e = engine.create();
    problems = [];

    constructor({ name, template } = {}) {
      old.register(this, this.#e);
      this.call('new', { name, template });
    }

    /** From what dump() returned, or from a parsed lab file. */
    static from(saved) {
      const lab = new Lab();
      lab.problems = lab.call('load', { lab: saved }).problems;
      return lab;
    }

    /** Any operation by name: lab.call('power', { device: 'R1', on: false }) */
    call(op, args = {}) {
      const r = engine.call(this.#e, { ...args, op });
      if (!r.ok) throw new NetzyError(r.error);
      return r.result;
    }

    dump() { return this.call('dump'); }
    state(device) { return this.call('state', { device }); }
    add(kind, name, options = {}) { return this.call('add', { ...options, kind, name }); }
    remove(device) { this.call('remove', { device }); }
    link(a, b, options = {}) { return this.call('link', { ...options, a, b }); }
    unlink(a) { this.call('unlink', { a }); }
    exec(device, command, session) { return this.call('exec', { device, command, session }); }
    config(device) { return this.call('config', { device, compact: true }); }
    configure(device, text, replace = false) { return this.call('configure', { device, text, replace }).problems; }
    ping(from, to, options = {}) { return this.call('ping', { ...options, from, to }); }
    traceroute(from, to) { return this.call('traceroute', { from, to }); }
    events(since = 0, limit = 1000) { return this.call('events', { since, limit }); }

    /** Command lines in privileged mode. Returns the output; a wrong command throws. */
    run(device, ...commands) {
      if (this.state(device).kind !== 'host') {
        this.exec(device, 'end', 'js');
        this.exec(device, 'enable', 'js');
      }
      const out = [];
      for (const line of commands.flatMap((c) => c.split('\n'))) {
        const r = this.exec(device, line, 'js');
        if (r.error) throw new NetzyError(`${device}: ${line}\n${r.output}`);
        if (r.output) out.push(r.output);
      }
      return out.join('\n');
    }
  };
}
