#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { start } from './lab.js';

const wait = new Int32Array(new SharedArrayBuffer(4));
const decoder = new StringDecoder('utf8');
let pending = '';
let ended = false;

// Reads what standard input has now, and waits when it has nothing yet.
function more() {
  const b = Buffer.alloc(4096);
  for (;;) {
    try {
      const n = fs.readSync(0, b, 0, b.length, null);
      if (n === 0) ended = true;
      else pending += decoder.write(b.subarray(0, n));
      return;
    } catch (e) {
      if (e.code === 'EOF') { ended = true; return; }
      if (e.code !== 'EAGAIN') throw e;
      Atomics.wait(wait, 0, 0, 15);
    }
  }
}

function line() {
  while (!pending.includes('\n') && !ended) more();
  if (!pending) return null;
  const i = pending.indexOf('\n');
  const l = i < 0 ? pending : pending.slice(0, i);
  pending = i < 0 ? '' : pending.slice(i + 1);
  return l.replace(/\r$/, '');
}

const SEQ = {
  '[A': 'up', '[B': 'down', '[C': 'right', '[D': 'left', '[H': 'home', '[F': 'end', '[3~': 'delete', '[1~': 'home', '[4~': 'end',
  OA: 'up', OB: 'down', OC: 'right', OD: 'left', OH: 'home', OF: 'end',
};

function key() {
  while (!pending && !ended) more();
  if (!pending) return null;
  const m = /^\x1b(\[[0-9;]*[A-Za-z~]|O[A-Z])/.exec(pending);
  if (m) {
    pending = pending.slice(m[0].length);
    return SEQ[m[1]] ?? 'other';
  }
  const c = String.fromCodePoint(pending.codePointAt(0));
  pending = pending.slice(c.length);
  if (c === '\r' && pending[0] === '\n') pending = pending.slice(1);
  if (c === '\r' || c === '\n') return 'enter';
  if (c === '\t') return 'tab';
  if (c === '\x7f' || c === '\b') return 'backspace';
  if (c === '\x1b') return 'other';
  if (c < ' ') return `ctrl+${String.fromCharCode(c.charCodeAt(0) + 96)}`;
  return `char:${c}`;
}

function put(fd, s) {
  let b = Buffer.from(s);
  while (b.length) {
    try {
      b = b.subarray(fs.writeSync(fd, b));
    } catch (e) {
      if (e.code === 'EPIPE') process.exit(0);
      if (e.code !== 'EAGAIN') throw e;
      Atomics.wait(wait, 0, 0, 5);
    }
  }
}

const attempt = (f) => {
  try { return { ok: f() ?? '' }; } catch (e) { return { error: e.message }; }
};

const jobs = {
  read: (q) => attempt(() => fs.readFileSync(q.path === '-' ? 0 : q.path, q.raw ? 'base64' : 'utf8')),
  write: (q) => attempt(() => {
    fs.mkdirSync(path.dirname(q.path), { recursive: true });
    fs.writeFileSync(q.path, q.base64 === undefined ? q.text : Buffer.from(q.base64, "base64"));
  }),
  info: () => ({
    os: { win32: 'windows', darwin: 'macos' }[process.platform] ?? process.platform,
    arch: { x64: 'x86_64', arm64: 'aarch64' }[process.arch] ?? process.arch,
    home: os.homedir(),
    data: process.env.LOCALAPPDATA ?? '',
    path: (process.env.PATH ?? process.env.Path ?? '').split(path.delimiter),
  }),
  exec: ({ cmd: [program, ...args], how }) => {
    const gone = (e) => ({ error: e.code === 'ENOENT' ? `${program} not found` : `${program}: ${e.message}` });
    if (how === 'detach') {
      // A missing program would only be reported after this one has ended.
      if (!fs.existsSync(program)) return { error: `${program} not found` };
      spawn(program, args, { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      return { code: 0, text: '' };
    }
    const r = spawnSync(program, args, { stdio: how === 'show' ? 'inherit' : ['ignore', 'pipe', 'pipe'], encoding: 'utf8', maxBuffer: 1 << 26, windowsHide: true });
    if (r.error) return gone(r.error);
    return { code: r.status ?? -1, text: how === 'show' ? '' : r.stdout + (r.status ? r.stderr : '') };
  },
  real: (q) => { try { return fs.realpathSync(q.path); } catch { return q.path; } },
  rename: (q) => attempt(() => fs.renameSync(q.from, q.to)),
  copy: (q) => attempt(() => { fs.copyFileSync(q.from, `${q.to}.new`); fs.renameSync(`${q.to}.new`, q.to); }),
  exists: (q) => fs.existsSync(q.path),
  print: (q) => put(1, q.text),
  error: (q) => put(2, `${q.text}\n`),
  wait: (q) => { Atomics.wait(wait, 0, 0, q.ms); return true; },
  line,
  key,
  tty: () => Boolean(process.stdin.isTTY && process.stdout.isTTY),
  color: () => Boolean(process.stdout.isTTY && !process.env.NO_COLOR),
  columns: () => process.stdout.columns || 80,
  raw: (q) => { process.stdin.setRawMode(q.on); },
};

const module = new WebAssembly.Module(fs.readFileSync(new URL('./netzy.wasm', import.meta.url)));
process.exit(start(module, (q) => jobs[q.do](q) ?? null).cli(process.argv.slice(2)));
