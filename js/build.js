// Compiles the engine to js/netzy.wasm.
import { execFileSync } from 'node:child_process';
import { copyFileSync, statSync } from 'node:fs';

const root = new URL('..', import.meta.url);
execFileSync('cargo', ['build', '--release', '--locked', '--lib', '--target', 'wasm32-unknown-unknown'], { cwd: root, stdio: 'inherit' });
const out = new URL('js/netzy.wasm', root);
copyFileSync(new URL('target/wasm32-unknown-unknown/release/netzy.wasm', root), out);
console.log(`js/netzy.wasm, ${Math.round(statSync(out).size / 1024)} KB`);
