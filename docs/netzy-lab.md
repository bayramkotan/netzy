<p align="center"><img src="images/lab/icon.png" width="96" alt=""></p>
<h1 align="center">Netzy Lab</h1>
<p align="center"><b>Put routers on a bench, plug the cables in, and see what every packet does and why.</b></p>
<p align="center">
  <a href="https://github.com/bayramkotan/netzy/releases?q=lab-v&expanded=true"><b>Download for Windows, macOS and Linux</b></a>
</p>

![A small company at work. A laptop on the Wi-Fi asks for an address; the firewall offers one, and the panel explains the packet on the cable](images/lab/simulation.png)

Netzy Lab is the graphical program around [netzy](../README.md). Devices of eleven vendors stand side by side with their real sockets and their own command languages: Cisco, Huawei, Juniper, Nokia, Arista, Aruba, H3C/HPE, MikroTik, Ruijie, Dell and ZTE. No device images, no virtual machines, no account.

## Say what you need, get a network

Departments, branches, guests, a second internet line: answer in plain words, and the network draws itself while you answer.

![The planner: departments and branches on the left, the network that comes out of it on the right](images/lab/plan.png)

One click builds it, with addresses, VLANs, routes, rules and encrypted tunnels. What must work is tested at once. Then break a cable and see what stops, and read why it is built the way it is.

![The network is built: three branches reach the head office through encrypted tunnels, and seven checks are green](images/lab/built.png)

## One network, four modes

Nothing is locked. The mode changes how you work, and you can change it at any time.

| Mode | How you work |
|---|---|
| **Beginner** | answer questions; get a network that works, with the reasons |
| **Intermediate** | click a device and open an app for the job: addresses, routes, VPN, who may go where. The commands are shown |
| **Advanced** | the terminals of eleven vendors, configurations and every table |
| **Expert** | many devices at once, every failure tried in turn, comparisons |

![A Juniper router in a ring of eight vendors shows the routes it learned from OSPF](images/lab/terminal.png)

![The same work by clicking: the VPN of a router, with its key and ciphers](images/lab/vpn.png)

## Look inside 35 protocols

From ARP and Wi-Fi to TLS, QUIC, IS-IS, BGP and IPsec. Watch a conversation travel through your own network, read it as a sequence, or open one packet and read it field by field. Save it for Wireshark, or open a recording of Wireshark here.

![HTTPS between two computers: the steps on the left, one packet opened byte by byte, and all packets below](images/lab/protocols.png)

## Prepare for an exam

43 networks with tasks, sorted by exam: CCNA, CCNP and CCIE, HCIA to HCIE, JNCIA to JNCIE, and those of Nokia, HPE Aruba, MikroTik and CompTIA. Work at leisure or against the clock, or take a mixed test of three labs. It also says what an exam asks that is not simulated here.

![The exams of Cisco with their codes, and the labs for CCNA sorted by subject](images/lab/exams.png)

What the network does decides whether a task is done, not how you typed it. Every task can be explained or solved, in the words of the vendor you chose.

![A lab: the network on the bench, its tasks beside it](images/lab/tasks.png)

Questions about addresses, routes, ports and configurations are made anew each time. Netzy has no ties to the makers of these exams, and none of this is a real exam question.

## Look things up

Small examples of what is typed most often, in the words of two vendors side by side:

![Two cables as one: the same job for Cisco and for Huawei](images/lab/examples.png)

Every command that works here, with what its words mean, and a calculator for IPv4 and IPv6 that is never more than a click away:

![The commands of a Cisco router about routing protocols](images/lab/commands.png)

![The calculator: network, mask, first and last address, and smaller networks](images/lab/calculator.png)

## And then the real device

Load a configuration over the console cable or SSH. A backup is taken first, the differences are shown, and nothing survives a restart until you say so. Or let it look around in your own network, without changing anything, and draw a lab of what it finds.

## Also in the box

- Servers, firewalls, access points, laptops, phones, printers and the internet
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

**[All packages](https://github.com/bayramkotan/netzy/releases?q=lab-v&expanded=true)** have a tag that begins with `lab-v`. A system that is missing in a release could not be built for it.

On Windows and Linux it is one command when netzy is there already; it installs Netzy Lab, keeps it up to date and opens it with the lab of the folder:

```
pip install netzy
nz gui
```

Neither Microsoft nor Apple knows the program yet. Windows may ask once: *More info*, *Run anyway*. On a Mac, after the first attempt: *System Settings*, *Privacy & Security*, *Open Anyway*.

The simulation has been tested against itself and its own test suite, not yet against hardware of every vendor. Read what is about to be typed into a real device.

## Who it belongs to

The engine, netzy, is open source under the MIT license. Netzy Lab itself is closed source and may be used free of charge on computers. © 2027 Bayram Kotan, [kotan.tech](https://kotan.tech). The names of vendors, systems and exams belong to their owners; Netzy Lab is independent of all of them.
