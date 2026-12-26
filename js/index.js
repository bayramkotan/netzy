import { readFileSync } from 'node:fs';
import { labClass, NetzyError, start } from './lab.js';

const module = new WebAssembly.Module(readFileSync(new URL('./netzy.wasm', import.meta.url)));
export const Lab = labClass(start(module));
/** Same as in the browser version, for code that runs in both. */
export const load = async () => Lab;
export { NetzyError };
