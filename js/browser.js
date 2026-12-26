import { labClass, NetzyError, start } from './lab.js';

let ready;
/** const Lab = await load(); a bundler that moves files passes the address of netzy.wasm. */
export function load(url = new URL('./netzy.wasm', import.meta.url)) {
  ready ??= (async () => {
    const bytes = await (await fetch(url)).arrayBuffer();
    return labClass(start(await WebAssembly.compile(bytes)));
  })();
  return ready;
}
export { NetzyError };
