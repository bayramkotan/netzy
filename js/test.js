import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Lab, NetzyError } from './index.js';
import { load } from './browser.js';

test('a lab', () => {
  const lab = new Lab({ template: 'two-routers' });
  assert.equal(lab.ping('PC1', 'PC2').received, 3);
  assert.match(lab.run('R1', 'show ip route'), /via 10\.0\.0\.2/);
  assert.deepEqual(Lab.from(lab.dump()).dump(), lab.dump());
  assert.throws(() => lab.run('R1', 'nonsense'), NetzyError);
  assert.throws(() => lab.state('nobody'), /no device/);
});

test('events for an animation', () => {
  const lab = new Lab({ template: 'vlans' });
  const { last } = lab.events();
  lab.ping('PC1', 'PC3', { count: 1 });
  const { events } = lab.events(last);
  assert.ok(events.some((e) => e.kind === 'send' && e.frame.vlan === 10));
});

test('two labs do not share anything', () => {
  const [a, b] = [new Lab(), new Lab()];
  a.add('router', 'R1');
  assert.equal(b.state().devices.length, 0);
});

test('the browser version', async () => {
  const wasm = readFileSync(new URL('./netzy.wasm', import.meta.url));
  const server = createServer((_, r) => r.end(wasm)).listen(0);
  await new Promise((ok) => server.once('listening', ok));
  const Browser = await load(`http://127.0.0.1:${server.address().port}/`);
  assert.equal(new Browser({ template: 'l3-switch' }).ping('PC1', 'PC2').received >= 4, true);
  server.close();
  server.closeAllConnections();
});

test('the command', () => {
  const cwd = mkdtempSync(path.join(tmpdir(), 'nz-'));
  const nz = (args, input = '') => spawnSync(process.execPath, [fileURLToPath(new URL('./cli.js', import.meta.url)), ...args], { cwd, input, encoding: 'utf8' });
  assert.equal(nz(['new', 'two-routers']).status, 0);
  assert.match(nz(['trace', 'PC1', 'PC2']).stdout, /answered in 5 ms/);
  assert.match(nz(['console', 'R1'], 'en\nconf t\nhostname Ağ\nhostname X\nend\n').stdout, /X#/);
  assert.match(nz(['config', 'R1']).stdout, /hostname X/);
  assert.equal(nz(['R1', 'nonsense']).status, 1);
  assert.match(nz(['rpc'], '{"op":"version","id":1}\n').stdout, /"id":1/);
});
