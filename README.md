# netzy

**A network engine.** Build a topology, type the commands you would type on the real devices, and follow every packet through every cable, switch and router. One Rust engine, the same from pip, npm and cargo: a command line, a library, and a JSON interface that gives a user interface everything it has to draw.

[![PyPI](https://img.shields.io/pypi/v/netzy)](https://pypi.org/project/netzy/) [![npm](https://img.shields.io/npm/v/netzy-js)](https://www.npmjs.com/package/netzy-js) [![crates.io](https://img.shields.io/crates/v/netzy)](https://crates.io/crates/netzy)

```
pip install netzy        # or: pipx install netzy
npm install -g netzy-js
cargo install netzy
```

Later, `netzy update` brings every copy on the computer to the newest version, whichever way it was installed: pip, pipx, uv, npm, cargo or a release file. `netzy update --check` only looks.

Two commands are installed, `netzy` and the short `nz`. They are the same. No device images, no virtual machines and no administrator rights are needed.

## Start

```
nz new two-routers          a ready-made lab in this folder (nz templates lists them)
nz show                     devices, addresses, cables
nz trace PC1 PC2            one packet, step by step
nz R1 "show ip route"       a command on a device
nz console R1               sit down at the device: Tab, ? and history work
nz gui                      the same lab in Netzy Lab, the graphical program (not public yet)
```

```
$ nz trace PC1 PC2
PC1 to 192.168.2.10

       0 ms  PC1        eth0        send     ICMP echo request 1
     0.5 ms  SW1        Gi0/24      forward  VLAN 1: 02:4e:5a:00:03:01 is behind this port
       1 ms  R1         Gi0/1       route    192.168.2.10 matches S 192.168.2.0/24, next hop 10.0.0.2
       1 ms  R1         Gi0/1       send     ICMP echo request 1
     1.5 ms  R2         Gi0/0       route    192.168.2.10 matches C 192.168.2.0/24, directly connected
       ...
```

When a packet does not arrive, the trace says where it stopped and why: `VLAN 10 is not allowed on this trunk`, `no route to 192.168.2.10`, `nobody answered the ARP request`.

Build your own:

```
nz new
nz add router R1
nz add switch SW1
nz add host PC1 PC2
nz link R1:g0/0 SW1:g0/24
nz link PC1 SW1
nz link PC2 SW1
nz PC1 "ip 10.0.0.11/24 10.0.0.1"
nz R1 "configure terminal" "interface g0/0" "ip address 10.0.0.1 255.255.255.0" "no shutdown"
nz ping PC1 R1
```

The lab is one readable file, `lab.netzy.json`, that fits in Git. `nz load R1 router.cfg` types an existing configuration into a device and lists every line it could not use; `nz export` writes all configurations as files. `nz shell` keeps the lab open, `nz help` shows the rest.

## What is simulated

| | |
|---|---|
| Devices | router, layer 2 switch, layer 3 switch, computer |
| Ethernet | MAC learning and ageing, flooding, VLANs, access and trunk ports, native and allowed VLANs, trunk negotiation |
| Spanning tree | on from the start; a tree per VLAN on Cisco (PVST+, Rapid PVST+), one for all on Huawei (MSTP, RSTP, STP), and both in one network. Priorities, `root primary`, costs, port priorities, edge ports |
| OSPF | areas and border routers, router IDs, costs, passive interfaces, designated routers, default route, redistribution; Cisco and Huawei as neighbours. A missing neighbour is explained: `no neighbour R2: area 0 here, area 1 there` |
| IPv4 | ARP and proxy ARP, longest match, static, default and floating static routes, subinterfaces (802.1Q), VLAN interfaces, loopbacks, secondary addresses, TTL |
| ICMP | ping, traceroute, unreachable, time exceeded |
| Command language | Cisco IOS: about 185 commands with abbreviations, `?`, Tab, `do`, `no`, `interface range`, output filters (`\| include`) and the messages of the device. `nz commands router` lists them. Huawei VRP: about 170 commands with views, `display`, `undo`, `display this` and hybrid ports; `nz add router R1 --vendor huawei`, `nz commands router --vendor huawei` |
| Between vendors | `nz convert FILE` translates a configuration between Cisco and Huawei and lists every line it could not carry over. `nz vendor R1 huawei` exchanges a device in the lab; cables and configuration stay |

A command that exists on real devices but not here says so (`% netzy does not simulate this command yet.`) instead of pretending. Spanning tree and OSPF are always in the state they settle in: their own messages are not sent as packets, and convergence takes no time. A loop of switches without spanning tree ends as a reported broadcast storm. HP/Aruba and Nokia command languages, BGP, templates and real devices over SSH are planned on the same engine.

## Python

```python
from netzy import Lab

lab = Lab(template="two-routers")
print(lab.run("R1", "show ip route"))
lab.run("R1", "configure terminal", "interface loopback 0", "ip address 9.9.9.9 255.255.255.255")
result = lab.ping("PC1", "PC2", trace=True)
print(result["received"], "of", result["sent"])
lab.save("lab.netzy.json")
```

## JavaScript

```js
import { Lab } from 'netzy-js';                  // Node
// import { load } from 'netzy-js/browser';      // browser: const Lab = await load();

const lab = new Lab({ template: 'vlans' });
console.log(lab.run('SW1', 'show vlan brief'));
const { events } = lab.ping('PC1', 'PC3', { trace: true });
```

## Rust

```rust
use netzy::Engine;
use serde_json::json;

let mut lab = Engine::template("two-routers")?;
let answer = lab.call(&json!({"op": "exec", "device": "R1", "command": "show version"}));
```

## For a user interface

Every operation is a JSON request, `{"op": "ping", "from": "PC1", "to": "PC2"}`, answered with `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`. Any other language can talk to `nz rpc`, one request per line. `{"op": "ops"}` lists the operations:

| Operations | |
|---|---|
| `new` `load` `dump` `templates` | start, open and save a lab |
| `state` | devices with positions, interfaces, addresses, VLANs, routes, ARP and MAC tables; cables with their state; spanning tree roles, OSPF neighbours and problems |
| `draw` | notes and coloured areas of a user interface, kept in the lab file |
| `add` `remove` `rename` `move` `power` `link` `unlink` | change the topology |
| `exec` `prompt` `help` `complete` `commands` | a device terminal: output, prompt, kind of error, log messages; several sessions per device |
| `config` `configure` | read and write configurations |
| `ping` `traceroute` `events` `advance` | send packets and receive every step with time, device, port and frame, ready to animate |

The state of a lab contains nothing vendor specific. Command languages sit on top of it.

## License

MIT. netzy is an independent project. It contains no vendor software; Cisco and IOS are trademarks of Cisco Systems, Huawei and VRP of Huawei Technologies.
