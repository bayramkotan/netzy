# netzy

**Build a network, type the commands of the real devices, and follow every packet.**

netzy is a network engine in one small program. Routers and switches of eleven vendors stand side by side, understand their own command languages, and forward real packets to each other. No device images, no virtual machines, no administrator rights.

[![PyPI](https://img.shields.io/pypi/v/netzy)](https://pypi.org/project/netzy/) [![npm](https://img.shields.io/npm/v/netzy-js)](https://www.npmjs.com/package/netzy-js) [![crates.io](https://img.shields.io/crates/v/netzy)](https://crates.io/crates/netzy) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/bayramkotan/netzy/blob/main/LICENSE)

![nz trace follows a ping from one office to another: into the VPN, encrypted through the internet, and out at the other end](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/trace.png)

## Netzy Lab

Prefer to see it? Netzy Lab is the graphical program around this engine, for the devices of every vendor here: Cisco, Huawei, Juniper, Nokia, Arista, Aruba, H3C/HPE, MikroTik, Ruijie, Dell and ZTE. They stand on one bench with their real sockets, each with its own command language, and every packet is explained.

[![Netzy Lab: a small company at work, with an explanation of the packet on the cable](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/simulation.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md)

**[Everything it can do, with pictures](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md)** · **[Download for Windows, macOS and Linux](https://github.com/bayramkotan/netzy/releases/tag/lab-v0.2.7)** · or `nz gui`

| | |
|:-:|:-:|
| [![One company with Juniper, Arista, Aruba, MikroTik and Cisco in it](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/mixed.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![From a few answers to a network that works](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/built.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| One company with Juniper, Arista, Aruba, MikroTik and Cisco in it | From a few answers to a network that works |
| [![Huawei VRP](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/terminal-huawei.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![Nokia SR Linux](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/terminal-nokia.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| Huawei VRP | Nokia SR Linux |
| [![Juniper Junos](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/terminal.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![MikroTik RouterOS](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/terminal-mikrotik.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| Juniper Junos | MikroTik RouterOS |
| [![Labs for HCIA, HCIP and HCIE](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/exams-huawei.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![Labs for JNCIA, JNCIS, JNCIP and JNCIE](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/exams-juniper.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| Labs for HCIA, HCIP and HCIE | Labs for JNCIA, JNCIS, JNCIP and JNCIE |
| [![A lab on Juniper routers, with the answer in Junos](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/lab-juniper.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![A lab on Nokia routers](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/lab-nokia.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| A lab on Juniper routers, with the answer in Junos | A lab on Nokia routers |
| [![The same job for Juniper and for MikroTik](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/examples-juniper-mikrotik.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![A Huawei configuration becomes one for Nokia](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/translate.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| The same job for Juniper and for MikroTik | A Huawei configuration becomes one for Nokia |
| [![Every command, here those of Huawei](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/commands-huawei.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![A VPN by clicking, on a Huawei router](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/vpn-huawei.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| Every command, here those of Huawei | A VPN by clicking, on a Huawei router |
| [![One packet, byte by byte](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/protocols.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![The calculator for IPv4 and IPv6](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/calculator.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| One packet, byte by byte | The calculator for IPv4 and IPv6 |
| [![Labs for CCNA, CCNP and CCIE](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/exams.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) | [![Seven colours, light and dark](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/dark.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md) |
| Labs for CCNA, CCNP and CCIE | Seven colours, light and dark |

It also prepares for the exams of eleven makers, 43 labs on the devices of whichever vendor you choose:

| Maker | Exams |
|---|---|
| Cisco | CCNA (200-301), CCNP Enterprise (350-401 ENCOR, 300-410 ENARSI), CCNP Data Center (350-601 DCCOR), CCNP Security (350-701 SCOR), CCNP Service Provider (350-501 SPCOR, 300-510 SPRI), CCIE Enterprise Infrastructure, CCIE Data Center, CCIE Security, CCIE Service Provider |
| Huawei | HCIA-Datacom (H12-811), HCIP-Datacom (H12-821, H12-831), HCIE-Datacom (H12-891) |
| Juniper | JNCIA-Junos (JN0-106), JNCIS-ENT (JN0-352), JNCIP-ENT (JN0-650), JNCIE-ENT (JPR-946) |
| Nokia | NRS I (4A0-100), NRS II (4A0-112, 4A0-113, 4A0-114, 4A0-103, 4A0-104) |
| HPE Aruba | ACA Campus Access (HPE6-A85), ACA Switching (HPE6-A86), ACP Campus Access (HPE7-A01) |
| Arista | ACE Associate (AN-FN-OP01), ACE Specialist Data Center (AN-DC-OP01, AN-DC-EN01) and Campus (AN-CA-OP01, AN-CA-EN01), ACE Expert (AN-EX-EX01) |
| H3C | H3CNE-RS+ (GB0-192), H3CSE-RS+ (GB0-372, GB0-382, GB0-392), H3CIE-RS+ (GB0-802) |
| MikroTik | MTCNA, MTCRE |
| Ruijie | RCNA / RGSA (C8211), RCNP / RGSP (C8311), RCIE / RGSE (C8511) |
| ZTE | ZCIA / ZCTA, ZCIP / ZCTP Network Product (32-201, 32-202) |
| CompTIA | Network+ (N10-009) |

On the phone:

[![Netzy Lab on a phone: the first screen, a running simulation, the exams, and the calculator](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/phone.png)](https://github.com/bayramkotan/netzy/blob/main/docs/netzy-lab.md)

The apps for Android and iOS will be offered on [kotan.tech](https://kotan.tech). Netzy Lab is closed source and free of charge on computers; this engine stays open source. Codes of exams are as of 1 January 2027; netzy has no ties to their makers.

## What it is good for

- **Learning and teaching.** `nz live` shows a network at work, slowly enough to read along, and says why each packet goes where it goes.
- **Trying a change first.** Load the configurations you have, change something, and let `nz check` and `nz whatif` tell you what breaks.
- **Moving between vendors.** `nz convert` translates a configuration and lists every line it could not carry over.
- **Designing.** `nz plan` turns "30 people in sales, a branch in Izmir, guests" into a configured network, with the reasons.
- **Real devices.** Back up, compare and load configurations over the console cable or SSH.
- **Building on it.** The same engine is a library for Python, JavaScript and Rust, with a JSON interface for everything else.

## Install

```
pip install netzy        # or: pipx install netzy
npm install -g netzy-js
cargo install netzy
```

Each of them brings the command `netzy` and its short form `nz`. Later, `netzy update` brings every copy on the computer to the newest version, whichever way it was installed: pip, pipx, uv, npm, cargo or a release file. `netzy update --check` only looks. Netzy Lab, when it is installed, is updated with it.

## The first five minutes

```
nz new two-routers          a ready-made lab in this folder
nz show                     devices, addresses, cables
nz trace PC1 PC2            one packet, step by step
nz R1 "show ip route"       a command on a device
nz console R1               sit down at the device: Tab, ? and history work
nz live                     the network at work (--step waits for Enter)
```

Now break something and look again:

```
nz set R1 "interface gi0/1" "shutdown"
nz trace PC1 PC2            says where the packet stopped, and why
nz undo                     take the change back
```

When a packet does not arrive, the trace names the reason: `VLAN 10 is not allowed on this trunk`, `no route to 192.168.2.10`, `nobody answered the ARP request`.

## Contents

[Eleven vendors](#eleven-vendors) · [Firewalls](#firewalls) · [Your own lab](#your-own-lab) · [Commands](#commands) · [Ready-made labs](#ready-made-labs) · [A network from answers](#a-network-from-answers) · [Templates for any vendor](#templates-for-any-vendor) · [Watching protocols](#watching-protocols) · [A real device](#a-real-device) · [The real network](#the-real-network) · [What is simulated](#what-is-simulated) · [What is not](#what-is-not) · [As a library](#as-a-library) · [For a user interface](#for-a-user-interface)

## Eleven vendors

![The same OSPF network asked on a Cisco, a Huawei and a MikroTik router, each in its own language](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/vendors.png)

Every device answers in its own language, and all of them work in one network. `nz new eight-vendors` puts eight of them into a ring.

| | Cisco IOS | Arista EOS | Aruba AOS-CX | Juniper Junos | Huawei VRP | H3C / HPE Comware | Nokia SR Linux | MikroTik RouterOS 7 | Ruijie RGOS | Dell OS10 | ZTE ZXR10 |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| VLANs, trunks, static routes | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Spanning tree | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | ✓ | ✓ |
| OSPF | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| IS-IS | ✓ | ✓ | – | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ |
| RIP | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | ✓ |
| EIGRP | ✓ | – | – | – | – | – | – | – | – | – | – |
| BGP | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| BGP with prefix lists, route policies, passwords, groups, summaries, route reflectors | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| LLDP neighbours | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| VRRP | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| IPv6 addresses and routes | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OSPFv3 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Access lists with ports | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| DHCP server | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | relay only | ✓ | ✓ | ✓ | ✓ |
| NAT behind one address | ✓ | ✓ | – | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | ✓ |
| Port forwarding, static NAT | ✓ | ✓ | – | – | ✓ | ✓ | – | ✓ | ✓ | – | ✓ |
| Several cables as one (LACP) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GRE tunnel | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | ✓ | ✓ |
| IPsec | ✓ | ✓ | – | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | – |

Some gaps are those of the device itself (SR Linux has no spanning tree), the others are still to come here. H3C and HPE share one system, Comware: `--vendor h3c` and `--vendor hpe` are the same. HSRP and CDP exist on Cisco. The texts of Ruijie, Dell and ZTE follow their manuals; none of them has been compared with a device yet.

## Firewalls

A FortiGate stands beside the eleven, with the language of FortiOS: tables, `edit`, `set`, `next`, `end`. Nothing passes from one zone to another unless a policy says so; the first policy that fits decides, and answers come back by themselves.

```
nz new zones
nz trace PC1 8.8.8.8
nz HOME "browse 203.0.113.2"
nz set FGT1 "config firewall policy" "edit 1" "set action deny" "end"
nz FGT1 "show firewall policy"
```

![The rules of a FortiGate in Netzy Lab: three that allow, and everything else is forbidden](https://raw.githubusercontent.com/bayramkotan/netzy/main/docs/images/lab/firewall-rules.png)

| | |
|---|---|
| Works | interfaces and VLANs, second addresses, `allowaccess`, zones, addresses and groups, services, policies with NAT, virtual IPs, DHCP server, static routes, OSPF, BGP sessions and networks, `get router info`, `execute ping` |
| Kept word by word, without effect | every other table of a configuration, such as users, logging and security profiles |
| Still to come | IPv6, VPN, route maps, high availability |

`nz vendor R1 fortinet` turns a router into a FortiGate with its addresses, routes, NAT and port forwarding, and back. The texts follow the manual of FortiOS 7; they have not been compared with a device yet.

## Your own lab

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


## Commands

| Build | |
|---|---|
| `nz new [TEMPLATE]` | start a lab in this folder, empty or ready-made |
| `nz add KIND NAME...` `nz link A B` | devices and cables; `nz unlink`, `nz remove`, `nz rename`, `nz power`, `nz move` |
| `nz set R1 "interface gi0/2" "shutdown"` | configure a device: all of the lines or none |
| `nz vendor R1 huawei` | exchange a device for one of another vendor, with its configuration |
| `nz vpn R1 R2` | a VPN between two routers: addresses, key and routes at both ends (`--plain`, `--check`, `--remove`); alone it lists the tunnels and what is wrong with them |
| `nz six` | IPv6 beside the IPv4 of this lab: addresses, routes and OSPFv3 for every device |
| `nz undo` `nz redo` | take the last change back, or do it again |

| Look | |
|---|---|
| `nz show` `nz find TEXT` | the network; where a name, address, MAC or VLAN is |
| `nz ping` `nz traceroute` `nz trace` | the way of a packet (`--six` over IPv6, `--packets` as a table) |
| `nz live` | the network at work, one conversation after another |
| `nz talk ospf` | what the devices say to each other; `nz talk http PC1 PC2 --packet 6` opens one packet byte by byte |
| `nz protocols` | the 35 protocols that can be watched |
| `nz check` `nz whatif` | mistakes in this lab; what stops when something fails |
| `nz image net.svg` | draw the network into a picture |

| Learn | |
|---|---|
| `nz certs` | the exams of eleven makers with their codes (as of 1 January 2027), and how many labs there are for each |
| `nz exams` `nz exams ccna` | 43 labs in three levels, or those for one exam and what it asks that is not simulated here |
| `nz exam ospf --vendor juniper` | open one on the devices of any vendor that can do it; `nz exam` shows its tasks and which are done |
| `nz answer 2` | how a task is solved, in the words of that vendor; `--do` does it |
| `nz calc 192.168.1.10/24 --split 26` | what an address of IPv4 or IPv6 says, and the smaller networks it makes |
| `nz quiz ccna` | 40 kinds of questions, made anew each time: addresses, routes, ports, standards, protocol states, who wins an election, whose language a configuration is |
| `nz examples` `nz example vlan --vendor nokia` | 38 small configurations in the words of any vendor |
| `nz commands router ospf cost` | the commands with these words, and what the words mean when only one is left |

| Files | |
|---|---|
| `nz config R1 --to juniper` `nz convert FILE --to V` | a configuration in the language of another vendor |
| `nz compare X [Y]` | what differs between two devices or files |
| `nz load` `nz export` | configurations into the lab, and out of it |
| `nz capture a.pcap PC1 PC2` `nz read a.pcap` | record for Wireshark, open a recording |

| The real world | |
|---|---|
| `nz ports` `nz terminal` `nz backup` `nz push` | a real device over its console cable or SSH |
| `nz discover --draw` | look into the real network, and make a lab of it |

`nz gui` opens the lab in Netzy Lab, the graphical program, and installs it first when it is not there. `nz help` lists everything, `nz help COMMAND` explains one, and `--json` prints results for programs.

## Ready-made labs

| `nz new ...` | |
|---|---|
| `two-routers` | two networks behind two routers, joined by static routes |
| `vlans` | two switches, two VLANs and a trunk between them |
| `router-on-a-stick` | one router port routes between two VLANs |
| `l3-switch` | a layer 3 switch routes between VLANs and to a router |
| `backup-route` | a floating static route takes over when a cable fails |
| `loop` | three switches in a ring; spanning tree closes one port and opens it when a cable fails |
| `ospf` | four routers of two vendors find the way around a broken cable by themselves |
| `zones` | a FortiGate between the internet, the office and a public web server |
| `company` | internet, firewall, server, printer, and phone and laptop on the Wi-Fi |
| `two-gateways` | two routers stand in for each other in front of one network |
| `bundle` | cables between switches that work as one (LACP) |
| `vpn` | two offices behind NAT and firewall, a Cisco and a Huawei, joined by an encrypted tunnel |
| `ipv6` | two offices with IPv4 and IPv6 side by side |
| `bgp` | a company with two providers, each under its own number |
| `two-vendors` `four-vendors` `eight-vendors` | mixed networks |
| `three-languages` | RIP, EIGRP and IS-IS in one network, with two routers that translate |

## A network from answers

Say who works where. The network is designed, addressed, configured and explained, in the language of any of the eleven vendors or a mix of them.

```
$ nz plan Sales=30 IT=8 --branch Izmir=12 --guests --two-lines --sturdy --vendor mixed
8 devices, 23 cables, 6 networks for 50 people

- Everything in the middle exists twice, and every switch has a cable to both. If one breaks, the traffic goes the other way by itself.
  SW1, SW2, CORE1, CORE2
...
$ nz plan Sales=30 --branch Izmir=12 --vpn    the branch over the internet, in an encrypted tunnel
$ nz plan Sales=30 --bundle --bgp             two cables to every floor that work as one (LACP), and BGP with the provider
$ nz plan Sales=30 --gates                    two switches in the middle share every gateway (VRRP)
$ nz check                  mistakes in this lab, and whether everybody reaches whom they should
$ nz whatif                 breaks every device and every cable once, on a copy, and says what stops
stops          SW1 fails: SALES-1 -x-> INTERNET, ...
keeps working  cable EDGE1:ge-0/0/0 - ISP1:GigabitEthernet0/0
```

`nz check` and `nz whatif` work in every lab, planned or not. Computers get their addresses from the gateways (DHCP), and the way out translates them (NAT), where the vendor can do that. The provider and the internet are played by a few routers.

## Templates for any vendor

A template describes a device; you fill in the values, and the configuration is written in the language of the vendor.

```
$ nz recipe branch-router --set hostname=OFFICE7 --set "lan=1 10.7.0.1/24" --to juniper
set system host-name OFFICE7
set interfaces ge-0/0/0 description "LAN"
set interfaces ge-0/0/0 unit 0 family inet address 10.7.0.1/24
...
```

`nz recipes` lists all 37 of them: switches (floor, core, bundles, ring, locked), whole offices with DHCP and NAT, guests, servers behind rules, two gateways, RIP, EIGRP, IS-IS and OSPF, BGP with one or two providers or inside the company, tunnels with and without IPsec, and IPv6. Your own file works too, with `{{name}}` or `{{name=example}}` where a value belongs.

The eleven: Cisco IOS, Huawei VRP, Juniper Junos, Nokia SR Linux, Arista EOS, Aruba AOS-CX, H3C and HPE Comware, MikroTik RouterOS 7, Ruijie RGOS, Dell SmartFabric OS10 and ZTE ZXR10. All of them can stand in a lab as well.

`nz convert FILE --to V` and `nz config DEVICE --to V` read and write all of them. What does not carry over is said in a note.

## Watching protocols

35 protocols can be played as real packets, through your lab, with its lists and its translation:

| | |
|---|---|
| Network | ARP, STP, LACP, LLDP, CDP, Wi-Fi (WPA2), ICMP, IPv6, UDP, TCP, QUIC |
| Between routers | OSPF, RIP, EIGRP, IS-IS, BGP, VRRP, IPsec, WireGuard |
| Services | DHCP, DNS, HTTP, HTTPS, SMTP, IMAP, FTP, SIP, MQTT |
| Management | SSH, NTP, SNMP, syslog, TFTP, RADIUS, LDAP |

```
nz talk https PC1 PC2                  message by message
nz talk https PC1 PC2 --packets        as a table of packets
nz talk https PC1 PC2 --packet 6       one of them byte by byte, with a sentence for every field
nz capture web.pcap https PC1 PC2      the same for Wireshark
```

## A real device

Over the console cable (USB-C, USB or RS-232) or over SSH. With the netzy of pip and cargo; the one of npm reaches neither.

```
nz ports                                     the cables on this computer
nz terminal /dev/ttyUSB0                     sit down at the device; Ctrl+] leaves
nz backup COM3 --vendor huawei               its configuration, into a file
nz backup admin@10.0.0.1 --vendor cisco      the same over SSH; --old speaks with old devices too
nz push admin@10.0.0.1 config.txt --via me@pc.example --vendor cisco    over a computer that reaches the device
nz push COM3 access-switch --vendor cisco --set hostname=SW7
```

`push` keeps a backup first, takes the names of the ports from the device itself, shows the lines that are not on it yet, and asks. Then it types them, reads the device again and shows what came and what went, with every command the device refused. Nothing survives a restart until you say so; Junos and SR Linux take all or nothing and go back by themselves after ten minutes unless you keep it. MikroTik keeps every change at once.

On a device that is not empty, `push` for Junos, SR Linux and RouterOS also takes away what stands in the way of the new text, such as an old address or VLAN of the same port, and changes what is there already instead of adding it twice.

SSH goes through the `ssh` program of the computer, with your keys, or with a password that is asked for and not stored. The key of a new device is taken when it is seen for the first time; if it changes later, the connection is refused. With `--via` the computer in between is entered first and the device from there (`ssh -W`); nothing is installed on it, and each of them gets only its own password.

This part was tested against the simulated devices on a serial line and with a stand-in for `ssh`, not yet against hardware of every vendor. Read what it is about to type.

## The real network

```
$ nz discover
192.168.1.0/24: 3 found
ADDRESS       NAME       LOOKS LIKE  VENDOR    MAC                OPEN
192.168.1.1   gw.home    router      mikrotik  48:a9:8a:11:22:33  ssh, https
192.168.1.2   core-sw    l3switch    cisco     70:6d:15:aa:bb:cc  ssh
192.168.1.20             printer               3c:2a:f4:00:11:22  printer
gw.home ether2 is wired to core-sw Gi1/0/1
```

It asks who is there, which of ten usual ports are open, and, where a device answers SNMP (version 2c, `--community WORD`), its name, vendor and neighbours (LLDP). It changes nothing, and it only takes private addresses, at most 4096 at once. Use it in networks that are yours or where you may. `--draw` makes a lab of what was found; cables no device told about are guessed. Configurations are not read by it; `nz backup` does that.

`nz read FILE` opens recordings of Wireshark and tcpdump (pcap and pcapng, Ethernet) as a table, and `--packet N` one packet byte by byte with a sentence for every field.

## What is simulated

| | |
|---|---|
| Devices | router, layer 2 switch, layer 3 switch, computer; server (services on and off, `nz SRV1 "service http off"`), laptop, phone, printer, access point with eight places on its Wi-Fi, firewall, and the internet |
| Firewall | remembers what goes out and lets only the answers in (`ip inspect`, as on Cisco IOS): TCP, UDP and ICMP; `show ip inspect sessions` |
| Ethernet | MAC learning and ageing, flooding, VLANs, access and trunk ports, native and allowed VLANs, trunk negotiation |
| Spanning tree | on from the start; a tree per VLAN on Cisco (PVST+, Rapid PVST+), one for all on the others (MSTP, RSTP), and all of them in one network. SR Linux has none, as on the device. Priorities, `root primary`, costs, port priorities, edge ports |
| OSPF | areas and border routers, router IDs, costs, passive interfaces, designated routers, default route, redistribution; all vendors as neighbours. A missing neighbour is explained: `no neighbour R2: area 0 here, area 1 there` |
| IS-IS | level 1 and level 2, areas and the way out of them, NET, metrics, passive interfaces, default route, all vendors that have it as neighbours. `nz check` says why two are none: `no neighbour R2: area 49.0001 here, area 49.0002 there, and only level 2 joins areas` |
| RIP | versions 1 and 2, whole classes and automatic summaries, silent interfaces, fifteen hops. Junos tells nothing until a policy lets it out, and netzy says so |
| EIGRP | the composite metric with bandwidth and delay, successors and spare ways, `variance`, routes from outside, topology table; only on Cisco, as on real devices |
| Redistribution | connected and static routes, OSPF, RIP, EIGRP and IS-IS into each other and into BGP, in the words of every vendor. Cisco wants a metric for RIP and EIGRP and tells nothing without one. A network goes through any number of protocols one after another: `nz new three-languages` |
| IPv4 | ARP and proxy ARP, longest match, static, default and floating static routes, subinterfaces (802.1Q), VLAN interfaces, loopbacks, secondary addresses, TTL |
| Access lists | permit and deny by source, destination and protocol (ip, icmp, tcp, udp), in or out at interfaces with an address: Cisco, Arista and Aruba lists, Huawei and HPE `acl`, Junos firewall filters, SR Linux ACLs, RouterOS `/ip firewall filter` in the forward chain. A dropped packet names the rule. Ports of TCP and UDP (`eq`, `range`, `gt`, `lt`) in all eleven languages; `log` writes a message that the device shows in its own way, on all of them; `neq` is not simulated |
| DHCP | address pools with exclusions, gateway and name server, relays, and computers that ask (`ip dhcp`); in the words of every vendor. SR Linux has only the relay. Lease times are read and not simulated |
| NAT | many computers behind the address of an interface (overload, masquerade): Cisco with inside, outside and route-maps for two lines, Arista, Huawei, HPE, Junos (as on SRX), RouterOS, Ruijie and ZTE. AOS-CX, SR Linux and OS10 do not translate, and say so. Port forwarding and fixed addresses (static NAT) on Cisco, Arista, Huawei, HPE, RouterOS, Ruijie and ZTE; `nz talk http OUT 203.0.113.1:8080` knocks at another port |
| Bundles | several cables as one: LACP (active, passive) or without asking (on); `channel-group`, `eth-trunk`, `port link-aggregation group`, as switch port or with an address. Every conversation stays on one cable, and when a cable fails the others go on. A member that does not fit is not used, and says why. In the words of all eleven vendors: `lag 1` on Aruba and Nokia, `ae1` on Juniper, `/interface bonding` on MikroTik |
| Programs | DNS, HTTP, HTTPS (TLS 1.3), SMTP, IMAP, FTP, SIP with voice, SSH, NTP, SNMP, syslog, TFTP, RADIUS and plain TCP from one device to another, as real packets that take the ways of the lab, with its lists and its translation. The device asked plays the server; a server that has the service switched off refuses |
| BGP | `router bgp`, `bgp`: sessions inside and between AS, several hops, source interface, next-hop-self, weight, default-originate, networks and redistribution; the shortest path wins, and another one takes over when a line fails. A session that does not come up is explained: `R2 is AS 65002, not 65009`. Prefix lists and route-maps for each neighbour and direction, with local preference, MED, weight, AS path and next hop, passwords, timers, summary networks and route reflectors, everywhere in the own words: `route-policy` on Huawei and HPE, `policy-statement` on Junos, `routing-policy` on SR Linux, `/routing filter rule` on RouterOS. Peer groups and what a neighbour is told and says on Cisco, Arista, Huawei and H3C/HPE. Several equally good ways at once (`maximum-paths`, `maximum load-balancing`, `multipath`) on all but RouterOS. Communities are set, matched, sent and obeyed (`no-export`, `no-advertise`) on all eleven. For IPv4 only; BFD is not simulated. In the words of all eleven vendors; a weight for a neighbour exists on Cisco, Arista, Huawei, HPE and Aruba |
| IPv6 | addresses by hand, EUI-64 or by themselves (SLAAC with router advertisements), neighbour discovery, static routes, ping and traceroute on all eleven vendors; OSPFv3 with areas on all eleven too. Access lists for IPv6 on all eleven. NAT and `ip inspect` look at IPv4 only: `nz check` says where IPv6 passes them by, and `nz six` leaves such networks out |
| VPN | tunnels between two routers: GRE on all but SR Linux, encrypted with IPsec on Cisco, Arista, Huawei, HPE, Juniper, MikroTik and Ruijie (a shared key, AES, SHA-2, Diffie-Hellman groups), also without GRE on all of these but MikroTik; Junos encrypts only without it. Packets really go through: wrapped, sent by the route of the outer address, unwrapped at the other end; OSPF runs over them. A tunnel that does not work says why: another key, another cipher, no route. The agreement on the key is worked out from both configurations and not played as packets. IPv6 goes through GRE tunnels, and OSPFv3 over them. SR Linux has none here |
| LLDP, CDP | who is at the other end of a cable. As on real devices LLDP is off on Cisco, Huawei and H3C/HPE until somebody switches it on (`lldp run`, `lldp enable`, `lldp global enable`); a silent neighbour is named with the command that is missing there. CDP on Cisco |
| Shared gateway | VRRP, and HSRP on Cisco: priority, preemption, one hardware address for the group; when the first router fails the other takes over and the computers go on. VRRP in the words of all eleven vendors |
| To watch only | the messages of IKEv2, WireGuard and the four messages of a Wi-Fi password: played as real packets between the devices of the lab. WireGuard and Wi-Fi cannot be configured yet, and change no route |
| ICMP | ping, traceroute, unreachable, time exceeded |
| Command language | Cisco IOS: about 360 commands with abbreviations, `?`, Tab, `do`, `no`, `interface range`, output filters (`\| include`) and the messages of the device. `nz commands router` lists them, `--vendor` those of the others. Huawei VRP: about 360 commands with views, `display`, `undo`, `display this` and hybrid ports; `nz add router R1 --vendor huawei`, `nz commands router --vendor huawei`. Arista EOS (about 310) and HPE Comware (about 350) have their own forms: `ip address 10.0.0.1/24`, `port access vlan 10`; their tables look like those of Cisco and Huawei. Aruba AOS-CX (about 170) has its own commands and tables |
| A draft first | Juniper Junos and Nokia SR Linux change a draft: `set`, `delete`, `edit`, `show \| compare`, `commit check`, `commit confirmed`, `rollback 1`, on Junos also `load` from the terminal, `annotate`, `rename`, `copy`, `insert`, `replace pattern`, `deactivate` and `activate`; `enter candidate`, `diff`, `commit now`, `save startup`. A mistake stops the commit and says where it is. Configurations are read as `set` lines or as blocks |
| Menus | MikroTik RouterOS 7: `/ip address add`, `set [find interface=ether1]`, `remove`, `print`, `/export`. Bridges with VLAN filtering, VLAN interfaces, routes, OSPF; every change works at once and is kept |
| Between vendors | `nz convert FILE` translates a configuration and lists every line it could not carry over. `nz vendor R1 huawei` exchanges a device in the lab; cables and configuration stay |

## What is not

A command that exists on real devices but not here says so (`% netzy does not simulate this command yet.`) instead of pretending. What belongs to the device itself - users, passwords, `line vty`, `aaa`, NTP, SNMP, SSH - is kept in the configuration word by word, and changes nothing in the simulation. Spanning tree and the routing protocols are always in the state they settle in, and convergence takes no time. Their messages can be watched and recorded: `nz talk ospf` tells the way from the first hello to the full neighbour, with real hello, database, request, update and acknowledge packets, and `nz talk stp` the election of the root. A loop of switches without spanning tree ends as a reported broadcast storm. So can those of RIP, EIGRP and IS-IS, LLDP and CDP. MPLS, VXLAN and quality of service are planned on the same engine. A device exchanged for one of a vendor that does not have something says what was left out.

## As a library

### Python

```python
from netzy import Lab

lab = Lab(template="two-routers")
print(lab.run("R1", "show ip route"))
lab.run("R1", "configure terminal", "interface loopback 0", "ip address 9.9.9.9 255.255.255.255")
result = lab.ping("PC1", "PC2", trace=True)
print(result["received"], "of", result["sent"])
lab.save("lab.netzy.json")
```

### JavaScript

```js
import { Lab } from 'netzy-js';                  // Node
// import { load } from 'netzy-js/browser';      // browser: const Lab = await load();

const lab = new Lab({ template: 'vlans' });
console.log(lab.run('SW1', 'show vlan brief'));
const { events } = lab.ping('PC1', 'PC3', { trace: true });
```

### Rust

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
| `config` `configure` `convert` `compare` | read, write, translate and compare configurations |
| `vendors` `recipes` `recipe` `fill` | templates with values |
| `calc` | what an address says |
| `certs` `examples` `example` `words` `nz-commands` `quiz` | exams with their labs; small configurations; what the words of a command mean; questions from a seed |
| `exams` `exam` `exam-answer` `exam-do` `leave-exam` | labs with tasks; what the network does decides whether a task is done |
| `plan` `goals` `check` `risks` `whatif` | a network from answers; who should reach whom; mistakes with a repair; what fails when something breaks |
| `wish` | configuration lines in Cisco's words, as the commands of a device of any vendor |
| `offer` `share` | DHCP for a network and NAT for a device, as lines for `wish` |
| `nz` `cli` | the command that does the same as a request; a line of the command line, run on the lab held by the program |
| `pair` `traffic` | who can speak a protocol here, or which ready-made lab can; what goes on in the network by itself |
| `record` `survey` | a recording of Wireshark; a lab from what `nz discover` found |
| `protocols` `decode` | what can be watched; one frame of the record byte by byte, with its layers and fields |
| `talk` `capture` | the messages of OSPF, spanning tree, DHCP and of programs, as steps like those of a ping; the frames of any of it as a pcap file in base64 |
| `ping` `traceroute` `events` `advance` | send packets and receive every step with time, device, port and frame, ready to animate |

The state of a lab contains nothing vendor specific. Command languages sit on top of it.

## Versions and questions

What changed in a version stands on the [releases page](https://github.com/bayramkotan/netzy/releases). Something behaves differently from the real device? [Open an issue](https://github.com/bayramkotan/netzy/issues) with the lab file, the command and what the device says.

From source: `cargo build --release`, and `cargo test` runs the tests.

## License

MIT. netzy is an independent project. It contains no vendor software; the names of vendors and their systems are trademarks of their owners.
