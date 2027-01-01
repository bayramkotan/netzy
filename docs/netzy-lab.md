<p align="center"><img src="images/lab/icon.png" width="96" alt=""></p>
<h1 align="center">Netzy Lab</h1>
<p align="center"><b>Put routers on a bench, plug the cables in, and see what every packet does and why.</b></p>
<p align="center">
  <a href="https://github.com/bayramkotan/netzy/releases/tag/lab-v0.2.8"><b>Download for Windows, macOS and Linux</b></a>
</p>

![A small company at work. A laptop on the Wi-Fi asks for an address; the firewall offers one, and the panel explains the packet on the cable](images/lab/simulation.png)

Netzy Lab is the graphical program around [netzy](../README.md). Devices of eleven vendors stand side by side with their real sockets and their own command languages: Cisco, Huawei, Juniper, Nokia, Arista, Aruba, H3C/HPE, MikroTik, Ruijie, Dell and ZTE. No device images, no virtual machines, no account.

## Say what you need, get a network

Departments, branches, guests, a second internet line: answer in plain words, and the network draws itself while you answer.

![The planner: departments and branches on the left, the network that comes out of it on the right](images/lab/plan.png)

One click builds it, with addresses, VLANs, routes, rules and encrypted tunnels. What must work is tested at once. Then break a cable and see what stops, and read why it is built the way it is.

![The network is built: three branches reach the head office through encrypted tunnels, and seven checks are green](images/lab/built.png)

The vendors can be mixed, as in real life. Here Juniper stands at the edge, Arista in the middle, Aruba on the floors and MikroTik in the branches:

![A company with two internet lines and two branches, built from the devices of five vendors](images/lab/mixed.png)

## One network, four modes

Nothing is locked. The mode changes how you work, and you can change it at any time.

| Mode | How you work |
|---|---|
| **Beginner** | answer questions; get a network that works, with the reasons |
| **Intermediate** | click a device and open an app for the job: addresses, routes, VPN, who may go where. The commands are shown |
| **Advanced** | the terminals of eleven vendors, configurations and every table |
| **Expert** | many devices at once, every failure tried in turn, comparisons |

![A Juniper router in a ring of eight vendors shows the routes it learned from OSPF](images/lab/terminal.png)

Every vendor answers in its own words. The same question, asked on Huawei, Nokia and MikroTik:

![Huawei VRP: display ospf peer brief](images/lab/terminal-huawei.png)

![Nokia SR Linux: show network-instance default protocols ospf neighbor](images/lab/terminal-nokia.png)

![MikroTik RouterOS: /routing ospf neighbor print](images/lab/terminal-mikrotik.png)

The same work by clicking looks alike for all of them:

![The VPN of a Huawei router, with its key and ciphers](images/lab/vpn-huawei.png)

## Look inside 35 protocols

From ARP and Wi-Fi to TLS, QUIC, IS-IS, BGP and IPsec. Watch a conversation travel through your own network, read it as a sequence, or open one packet and read it field by field. Save it for Wireshark, or open a recording of Wireshark here.

![HTTPS between two computers: the steps on the left, one packet opened byte by byte, and all packets below](images/lab/protocols.png)

## Prepare for an exam

43 networks with tasks for the exams of eleven makers, not of one alone. Work at leisure or against the clock, or take a mixed test of three labs. It also says what an exam asks that is not simulated here.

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

![The labs for Huawei: HCIA, HCIP and HCIE](images/lab/exams-huawei.png)

![The labs for Juniper: JNCIA, JNCIS, JNCIP and JNCIE](images/lab/exams-juniper.png)

![The labs for Cisco: CCNA, CCNP and CCIE](images/lab/exams.png)

![The labs for H3C: H3CNE, H3CSE and H3CIE](images/lab/exams-h3c.png)

What the network does decides whether a task is done, not how you typed it. A lab opens on the devices of any vendor that can do it, and every task can be explained or solved in the words of that vendor:

![OSPF in three areas on Juniper routers; the first task is explained in Junos](images/lab/lab-juniper.png)

![Two providers, one of them preferred, on Nokia routers](images/lab/lab-nokia.png)

Codes are as of 1 January 2027; ask the maker before you book. Forty kinds of questions are made anew each time: addresses, routes, ports, standards, protocol states, who wins an election, whose language a configuration is. Netzy has no ties to the makers of these exams, and none of this is a real exam question.

![A question with its answer and the reason](images/lab/questions.png)

## Templates for one device

37 templates under headings, with a search: switches, offices, guests, servers, two gateways, every routing protocol, BGP, tunnels, IPv6. Fill in the values, choose a vendor, and copy the text, put the device on the bench, or load it into a real one.

![The templates for BGP, with the values on the left and the configuration on the right](images/lab/templates.png)

## Firewalls

A FortiGate with its zones and policies. Who may go where is a list to click, in the order in which it is asked, and below it stands what the device will be told:

![The rules of a FortiGate: three that allow, and everything else is forbidden](images/lab/firewall-rules.png)

A ready-made lab has the internet, an office and a public web server around one:

![The internet, a FortiGate, an office with a switch and two computers, and a web server](images/lab/firewall-lab.png)

## Look things up

Small examples of what is typed most often, in the words of two vendors side by side:

![A VLAN and a port in it: the same job for Juniper and for MikroTik](images/lab/examples-juniper-mikrotik.png)

A whole configuration can be translated too, between any two of the eleven. What does not carry over is listed:

![A Huawei configuration on the left becomes one for Nokia on the right](images/lab/translate.png)

Every command that works here, with what its words mean, and a calculator for IPv4 and IPv6 that is never more than a click away:

![The commands of a Huawei router about routing protocols, with the words of one of them explained](images/lab/commands-huawei.png)

![The calculator: tap an example or say how many devices there are, and the answer stands in a sentence](images/lab/calculator.png)

## And then the real device

Load a configuration over the console cable or SSH. A backup is taken first, the differences are shown, and nothing survives a restart until you say so. Or let it look around in your own network, without changing anything, and draw a lab of what it finds.

## Also in the box

- Servers, firewalls (Cisco and FortiGate), access points, laptops, phones, printers and the internet
- RIP, EIGRP, IS-IS, OSPF, BGP, VRRP, LACP, spanning tree, DHCP, NAT, access rules, GRE and IPsec; IPv4 and IPv6
- Templates with values to fill in; notes and coloured areas; the network as a picture; undo for everything
- Fifteen languages, light and dark, seven colours
- Everything you do with the mouse is also shown as an `nz` command

![The same ring of eight vendors, in dark violet](images/lab/dark.png)

## On the phone and the tablet

The same program and the same engine, laid out for a finger: networks, simulation, labs for exams, examples, terminals, and real devices over SSH.

![Netzy Lab on a phone: the first screen, a running simulation with one line below it, the exams, and the calculator](images/lab/phone.png)

The apps for Android and iOS are not among the packages here. They will be offered on [kotan.tech](https://kotan.tech).

## Get it

| System | Package |
|---|---|
| Windows 10 and 11 | `..._windows-x86_64_setup.exe`, no administrator rights needed |
| macOS, Apple silicon and Intel | `..._macos-universal.dmg` |
| Debian, Ubuntu, Mint | `..._linux-x86_64.deb` |
| Fedora, openSUSE | `..._linux-x86_64.rpm` |
| Arch, CachyOS | `..._linux-x86_64.pkg.tar.zst` |
| any Linux with GTK 3 | `..._linux-x86_64.AppImage` |

**[All packages](https://github.com/bayramkotan/netzy/releases/tag/lab-v0.2.8)** have a tag that begins with `lab-v`. A system that is missing in a release could not be built for it.

On Windows and Linux it is one command when netzy is there already; it installs Netzy Lab, keeps it up to date and opens it with the lab of the folder:

```
pip install netzy
nz gui
```

Neither Microsoft nor Apple knows the program yet. Windows may ask once: *More info*, *Run anyway*. On a Mac, after the first attempt: *System Settings*, *Privacy & Security*, *Open Anyway*.

The simulation has been tested against itself and its own test suite, not yet against hardware of every vendor. Read what is about to be typed into a real device.

## Who it belongs to

The engine, netzy, is open source under the MIT license. Netzy Lab itself is closed source and may be used free of charge on computers. © 2027 Bayram Kotan, [kotan.tech](https://kotan.tech). The names of vendors, systems and exams belong to their owners; Netzy Lab is independent of all of them.
