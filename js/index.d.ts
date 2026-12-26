export type Kind = 'router' | 'switch' | 'l3switch' | 'host';
export interface Reply { output: string; prompt: string; closed: boolean; log: string[]; error: null | 'invalid' | 'incomplete' | 'ambiguous' | 'unsupported' | 'rejected' }
export interface Probe { result: 'reply' | 'timeout' | 'unreachable' | 'ttl-exceeded' | 'no-route'; from: string | null; ttl: number; ms: number }
export interface Problem { line: number; text: string; error: string; message: string; device?: string }
export interface NetEvent {
  seq: number; time_us: number; device: string; interface: string; kind: string; text: string;
  frame?: { protocol: string; from: string; to: string; source_mac: string; destination_mac: string; vlan: number | null; bytes: number; info: string };
}
export interface PingResult { to: string; sent: number; received: number; storm: boolean; probes: Probe[]; events?: NetEvent[] }
export declare class NetzyError extends Error {}
export declare class Lab {
  constructor(options?: { name?: string; template?: string });
  static from(saved: object): Lab;
  problems: Problem[];
  call(op: string, args?: Record<string, unknown>): any;
  dump(): any;
  state(device?: string): any;
  add(kind: Kind, name: string, options?: { ports?: number; x?: number; y?: number }): any;
  remove(device: string): void;
  link(a: string, b: string, options?: { latency_ms?: number }): { a: string; b: string; up: boolean };
  unlink(a: string): void;
  exec(device: string, command: string, session?: string): Reply;
  run(device: string, ...commands: string[]): string;
  config(device: string): string;
  configure(device: string, text: string, replace?: boolean): Problem[];
  ping(from: string, to: string, options?: { count?: number; size?: number; source?: string; trace?: boolean }): PingResult;
  traceroute(from: string, to: string): { to: string; reached: boolean; storm: boolean; hops: Probe[][] };
  events(since?: number, limit?: number): { events: NetEvent[]; last: number };
}
export declare function load(wasm?: URL | string): Promise<typeof Lab>;
