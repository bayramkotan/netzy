//! The Cisco IOS dialect: modes, commands, messages and configuration text.
use crate::grammar::*;
use crate::model::*;
use crate::net::*;
use crate::sim::*;
use crate::show;

#[derive(Clone, PartialEq, Debug)]
pub enum At {
    User,
    Priv,
    Config,
    /// Interface names; several with `interface range`.
    If(Vec<String>),
    Vlan(Vec<u16>),
    /// OSPF by its process number.
    Router(u16),
    /// An OSPF area, at Huawei.
    Area(u16, u32),
    /// An access list by its name.
    Acl(String),
    /// And one for IPv6.
    Acl6(String),
    /// A pool of addresses by its name; empty: the server around them.
    Pool(String),
    /// One step of a route-map or route policy: name and number.
    Map(String, u32),
    /// BGP by its AS number.
    Bgp(u32),
    /// OSPFv3 by its process number.
    Ospf6(u16),
    /// A shared gateway of interfaces, at Aruba.
    Gate(Vec<String>, u8),
    /// A section of a VPN: K how a key is agreed on, T how packets are protected, Y a profile, Z the other end, W its key.
    Vpn(char, String),
    /// A section that only a relative of Cisco has, and the port or neighbour inside it; see kin.rs.
    Kin(char, Vec<String>),
    /// RIP, EIGRP or IS-IS with its number or name.
    Igp(crate::igp::P, String),
    /// A section that is not simulated yet: its lines are reported, not applied.
    Skip(&'static str),
}

#[derive(Clone)]
pub struct Session {
    pub at: At,
    pub history: Vec<String>,
    /// The place in a tree of statements or menus.
    pub path: Vec<String>,
    pub(crate) banner: Option<(char, String)>,
    /// A configuration being typed or pasted, until Ctrl D: how it is taken, and its lines.
    pub(crate) paste: Option<(String, String)>,
    /// Tables of FortiOS that are being changed, until `next` or `end`.
    pub(crate) work: Option<Vec<crate::forti::Table>>,
}

impl Default for Session {
    fn default() -> Session {
        Session { at: At::User, history: vec![], path: vec![], banner: None, paste: None, work: None }
    }
}

impl Session {
    pub fn config() -> Session {
        Session { at: At::Config, ..Default::default() }
    }
}

#[derive(Default, Debug)]
pub struct Reply {
    pub out: String,
    /// invalid, incomplete, ambiguous, unsupported or rejected.
    pub error: Option<&'static str>,
    pub closed: bool,
}

pub(crate) fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}
fn rejected(out: impl Into<String>) -> Reply {
    err("rejected", out)
}

#[macro_export]
#[doc(hidden)]
macro_rules! commands {
    ($($m:literal $o:literal $p:literal $i:literal)*) => { &[$($crate::grammar::Cmd { modes: $m, only: $o, pat: $p, id: $i }),*] };
}

// Modes: U user, P privileged, C global, I interface, V vlan, R router.
// Devices: r router, s switch, l layer 3 switch.
pub static CMDS: &[Cmd] = crate::commands! {
    "UP" "" "enable" "enable"
    "P" "" "disable" "disable"
    "UP" "" "exit" "leave"
    "UP" "" "logout" "leave"
    "P" "" "configure terminal" "conf"
    "UP" "" "ping A.B.C.D" "ping"
    "UP" "" "ping WORD" "ping"
    "P" "" "ping A.B.C.D LINE" "ping"
    "UP" "" "traceroute A.B.C.D" "trace"
    "UP" "" "traceroute WORD" "trace"
    "P" "" "write" "save"
    "P" "" "write memory" "save"
    "P" "" "write erase" "erase"
    "P" "" "copy running-config startup-config" "save"
    "P" "" "erase startup-config" "erase"
    "P" "" "reload" "reload"
    "P" "" "clear arp-cache" "clear-arp"
    "P" "sl" "clear mac address-table dynamic" "clear-mac"
    "P" "" "clear counters" "clear-count"
    "UP" "" "terminal length <0-512>" "nothing"
    "UP" "" "terminal width <0-512>" "nothing"
    "P" "" "terminal monitor" "nothing"
    "UP" "" "show version" "sh-ver"
    "UP" "" "show clock" "sh-clock"
    "UP" "" "show logging" "sh-log"
    "C" "" "logging buffered" "nothing"
    "C" "" "logging buffered <4096-2147483647>" "nothing"
    "UP" "" "show history" "sh-hist"
    "UP" "" "show arp" "sh-arp"
    "UP" "" "show ip arp" "sh-arp"
    "C" "" "lldp run" "ll-on"
    "C" "" "no lldp run" "ll-off"
    "C" "" "cdp run" "ll-cdp"
    "C" "" "no cdp run" "ll-no-cdp"
    "I" "" "lldp transmit" "ll-tx"
    "I" "" "no lldp transmit" "ll-no-tx"
    "I" "" "lldp receive" "ll-rx"
    "I" "" "no lldp receive" "ll-no-rx"
    "I" "" "cdp enable" "ll-if-cdp"
    "I" "" "no cdp enable" "ll-if-no-cdp"
    "UP" "" "show lldp" "ls-all"
    "UP" "" "show lldp neighbors" "ls-near"
    "UP" "" "show lldp neighbors detail" "ls-detail"
    "UP" "" "show lldp neighbors IFACE" "ls-near"
    "UP" "" "show lldp neighbors IFACE detail" "ls-detail"
    "UP" "" "show lldp interface" "ls-if"
    "UP" "" "show lldp interface IFACE" "ls-if"
    "UP" "" "show cdp" "lc-all"
    "UP" "" "show cdp neighbors" "lc-near"
    "UP" "" "show cdp neighbors detail" "lc-detail"
    "UP" "" "show cdp entry *" "lc-entry"
    "UP" "" "show cdp entry WORD" "lc-entry"
    "P" "" "show running-config" "sh-run"
    "P" "" "show running-config interface IFACE" "sh-run-if"
    "P" "" "show startup-config" "sh-start"
    "UP" "" "show interfaces" "sh-int"
    "UP" "" "show interfaces IFACE" "sh-int"
    "UP" "" "show interfaces description" "sh-int-desc"
    "UP" "sl" "show interfaces status" "sh-int-status"
    "UP" "sl" "show interfaces trunk" "sh-int-trunk"
    "UP" "sl" "show interfaces switchport" "sh-int-sw"
    "UP" "sl" "show interfaces IFACE switchport" "sh-int-sw"
    "UP" "" "show ip interface brief" "sh-ip-brief"
    "UP" "" "show ip interface" "later"
    "UP" "" "show ip interface IFACE" "later"
    "UP" "sl" "show interfaces IFACE status" "later"
    "UP" "sl" "show interfaces IFACE trunk" "later"
    "UP" "rl" "show ip route" "sh-route"
    "UP" "rl" "show ip route static" "sh-route-s"
    "UP" "rl" "show ip route connected" "sh-route-c"
    "UP" "rl" "show ip route A.B.C.D" "sh-route-to"
    "UP" "sl" "show mac address-table" "sh-mac"
    "UP" "sl" "show mac address-table dynamic" "sh-mac"
    "UP" "sl" "show mac address-table vlan <1-4094>" "sh-mac-vlan"
    "UP" "sl" "show mac address-table interface IFACE" "sh-mac-if"
    "UP" "sl" "show vlan" "sh-vlan"
    "UP" "sl" "show vlan brief" "sh-vlan"
    "UP" "sl" "show vlan id <1-4094>" "sh-vlan-id"

    "UP" "rl" "show ip route ospf" "sh-route-o"
    "UP" "rl" "show ip protocols" "sh-protocols"
    "UP" "rl" "show ip ospf" "sh-ospf"
    "UP" "rl" "show ip ospf neighbor" "sh-ospf-nei"
    "UP" "rl" "show ip ospf interface" "sh-ospf-if"
    "UP" "rl" "show ip ospf interface IFACE" "sh-ospf-if"
    "UP" "rl" "show ip ospf interface brief" "sh-ospf-brief"
    "UP" "sl" "show spanning-tree" "sh-stp"
    "UP" "sl" "show spanning-tree vlan <1-4094>" "sh-stp"

    "CIVRLDMBXGKTYZO6789" "" "end" "end"
    "CIVRLDMBXGKTYZO6789" "" "exit" "up"
    "CIVRLDMBXGKTYZO6789" "" "do LINE" "do"
    "C" "" "hostname WORD" "host"
    "C" "" "no hostname" "no-host"
    "C" "" "interface IFACE" "int"
    "C" "" "interface range LINE" "int-range"
    "C" "" "no interface IFACE" "no-int"
    "C" "" "default interface IFACE" "def-int"
    "C" "" "banner motd LINE" "banner"
    "C" "" "no banner motd" "no-banner"
    "C" "" "ip domain-lookup" "dns"
    "C" "" "ip domain lookup" "dns"
    "C" "" "no ip domain-lookup" "no-dns"
    "C" "" "no ip domain lookup" "no-dns"
    "C" "sl" "vlan VLANS" "vlan"
    "C" "sl" "no vlan VLANS" "no-vlan"
    "C" "rl" "ip routing" "routing"
    "C" "rl" "no ip routing" "no-routing"
    "C" "sl" "ip default-gateway A.B.C.D" "gw"
    "C" "sl" "no ip default-gateway" "no-gw"
    "C" "sl" "no ip default-gateway A.B.C.D" "no-gw"
    "C" "rl" "ip route A.B.C.D A.B.C.D A.B.C.D" "route-via"
    "C" "rl" "ip route A.B.C.D A.B.C.D A.B.C.D <1-255>" "route-via"
    "C" "rl" "ip route A.B.C.D A.B.C.D A.B.C.D name WORD" "route-via-name"
    "C" "rl" "ip route A.B.C.D A.B.C.D A.B.C.D <1-255> name WORD" "route-via-name"
    "C" "rl" "ip route A.B.C.D A.B.C.D IFACE" "route-out"
    "C" "rl" "ip route A.B.C.D A.B.C.D IFACE <1-255>" "route-out"
    "C" "rl" "ip route A.B.C.D A.B.C.D IFACE A.B.C.D" "route-both"
    "C" "rl" "ip route A.B.C.D A.B.C.D IFACE A.B.C.D <1-255>" "route-both"
    "C" "rl" "no ip route A.B.C.D A.B.C.D" "no-route"
    "C" "rl" "no ip route A.B.C.D A.B.C.D A.B.C.D" "no-route-via"
    "C" "rl" "no ip route A.B.C.D A.B.C.D A.B.C.D <1-255>" "no-route-via"
    "C" "rl" "no ip route A.B.C.D A.B.C.D IFACE" "no-route-out"
    "C" "rl" "no ip route A.B.C.D A.B.C.D IFACE <1-255>" "no-route-out"
    "C" "rl" "no ip route A.B.C.D A.B.C.D IFACE A.B.C.D" "no-route-out"

    "C" "sl" "spanning-tree mode pvst" "p-stp-mode-pvst"
    "C" "sl" "spanning-tree mode rapid-pvst" "p-stp-mode-rapid-pvst"
    "C" "sl" "spanning-tree mode mst" "later"
    "C" "sl" "spanning-tree extend system-id" "nothing"
    "C" "sl" "spanning-tree vlan VLANS" "p-stp-on"
    "C" "sl" "no spanning-tree vlan VLANS" "p-stp-off"
    "C" "sl" "spanning-tree vlan VLANS priority <0-61440>" "p-stp-prio"
    "C" "sl" "no spanning-tree vlan VLANS priority" "p-stp-no-prio"
    "C" "sl" "spanning-tree vlan VLANS root primary" "p-stp-root1"
    "C" "sl" "spanning-tree vlan VLANS root secondary" "p-stp-root2"
    "C" "rl" "router ospf <1-65535>" "p-ospf"
    "C" "rl" "no router ospf <1-65535>" "p-no-ospf"

    "C" "" "ip access-list extended WORD" "acl-ext"
    "C" "" "ip access-list standard WORD" "acl-std"
    "C" "" "no ip access-list extended WORD" "acl-no"
    "C" "" "no ip access-list standard WORD" "acl-no"
    "C" "" "access-list <1-199> permit LINE" "acl-line-permit"
    "C" "" "access-list <1-199> deny LINE" "acl-line-deny"
    "C" "" "access-list <1-199> remark LINE" "nothing"
    "C" "" "no access-list <1-199>" "acl-no"
    "L" "" "permit LINE" "acl-permit"
    "L" "" "deny LINE" "acl-deny"
    "L" "" "remark LINE" "nothing"
    "L" "" "<1-2147483647> LINE" "acl-seq"
    "L" "" "no <1-2147483647>" "acl-no-seq"
    "L" "" "no permit LINE" "acl-no-permit"
    "L" "" "no deny LINE" "acl-no-deny"
    "I" "" "ip access-group WORD in" "acl-in"
    "I" "" "ip access-group WORD out" "acl-out"
    "I" "" "no ip access-group WORD in" "acl-no-in"
    "I" "" "no ip access-group WORD out" "acl-no-out"
    "C" "rl" "ip inspect name WORD WORD" "fw-name"
    "C" "rl" "no ip inspect name WORD" "fw-no"
    "I" "rl" "ip inspect WORD in" "fw-in"
    "I" "rl" "ip inspect WORD out" "fw-out"
    "I" "rl" "no ip inspect WORD in" "fw-no-in"
    "I" "rl" "no ip inspect WORD out" "fw-no-out"
    "UP" "rl" "show ip inspect sessions" "fw-show"
    "UP" "" "show access-lists" "acl-show"
    "UP" "" "show access-lists WORD" "acl-show"
    "UP" "" "show ip access-lists" "acl-show"
    "UP" "" "show ip access-lists WORD" "acl-show"
    "P" "" "clear access-list counters" "acl-clear"

    "C" "" "ip dhcp excluded-address A.B.C.D" "sv-excl"
    "C" "" "ip dhcp excluded-address A.B.C.D A.B.C.D" "sv-excl"
    "C" "" "no ip dhcp excluded-address A.B.C.D" "sv-no-excl"
    "C" "" "no ip dhcp excluded-address A.B.C.D A.B.C.D" "sv-no-excl"
    "C" "" "ip dhcp pool WORD" "sv-pool"
    "C" "" "no ip dhcp pool WORD" "sv-no-pool"
    "C" "" "service dhcp" "nothing"
    "D" "" "network A.B.C.D MASK" "sv-net"
    "D" "" "no network" "sv-no-net"
    "D" "" "default-router A.B.C.D" "sv-gw"
    "D" "" "no default-router" "sv-no-gw"
    "D" "" "dns-server A.B.C.D" "sv-dns"
    "D" "" "dns-server A.B.C.D A.B.C.D" "sv-dns"
    "D" "" "no dns-server" "sv-no-dns"
    "D" "" "domain-name WORD" "nothing"
    "D" "" "lease <0-365>" "nothing"
    "D" "" "lease infinite" "nothing"
    "C" "rl" "ip nat inside source list WORD interface IFACE overload" "sv-nat"
    "C" "rl" "no ip nat inside source list WORD interface IFACE overload" "sv-no-nat"
    "C" "rl" "no ip nat inside source list WORD" "sv-no-nat"
    "C" "rl" "ip nat inside source route-map WORD interface IFACE overload" "sv-nat-map"
    "C" "rl" "no ip nat inside source route-map WORD interface IFACE overload" "sv-no-nat-map"
    "C" "rl" "no ip nat inside source route-map WORD" "sv-no-nat-map"
    "I" "" "ip helper-address A.B.C.D" "sv-relay"
    "I" "" "no ip helper-address A.B.C.D" "sv-no-relay"
    "I" "" "no ip helper-address" "sv-no-relays"
    "C" "rl" "ip nat inside source static A.B.C.D A.B.C.D" "dr-1"
    "C" "rl" "no ip nat inside source static A.B.C.D A.B.C.D" "dr-no-1"
    "C" "rl" "ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-t"
    "C" "rl" "ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535> extendable" "dr-t"
    "C" "rl" "ip nat inside source static tcp A.B.C.D <1-65535> interface IFACE <1-65535>" "dr-ti"
    "C" "rl" "ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-u"
    "C" "rl" "ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535> extendable" "dr-u"
    "C" "rl" "ip nat inside source static udp A.B.C.D <1-65535> interface IFACE <1-65535>" "dr-ui"
    "C" "rl" "no ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-no-t"
    "C" "rl" "no ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535> extendable" "dr-no-t"
    "C" "rl" "no ip nat inside source static tcp A.B.C.D <1-65535> interface IFACE <1-65535>" "dr-no-ti"
    "C" "rl" "no ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-no-u"
    "C" "rl" "no ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535> extendable" "dr-no-u"
    "C" "rl" "no ip nat inside source static udp A.B.C.D <1-65535> interface IFACE <1-65535>" "dr-no-ui"
    "I" "rl" "ip nat inside" "sv-inside"
    "I" "" "channel-group <1-128> mode active" "lg-active"
    "I" "" "channel-group <1-128> mode passive" "lg-passive"
    "I" "" "channel-group <1-128> mode on" "lg-on"
    "I" "" "no channel-group" "lg-no"
    "I" "" "no channel-group <1-128>" "lg-no"
    "UP" "" "show etherchannel summary" "ld-show"
    "I" "rl" "ip nat outside" "sv-outside"
    "I" "rl" "no ip nat inside" "sv-no-side"
    "I" "rl" "no ip nat outside" "sv-no-side"
    "UP" "" "show ip dhcp binding" "sv-show-lease"
    "UP" "" "show ip dhcp pool" "sv-show-pool"
    "UP" "rl" "show ip nat translations" "sv-show-nat"
    "P" "rl" "clear ip nat translation *" "sv-clear-nat"
    "P" "" "clear ip dhcp binding *" "sv-clear-lease"

    "R" "rl" "router-id A.B.C.D" "p-rid"
    "R" "rl" "no router-id" "p-no-rid"
    "R" "rl" "network A.B.C.D A.B.C.D area <0-4294967295>" "p-net"
    "R" "rl" "network A.B.C.D A.B.C.D area A.B.C.D" "p-net"
    "R" "rl" "no network A.B.C.D A.B.C.D area <0-4294967295>" "p-no-net"
    "R" "rl" "no network A.B.C.D A.B.C.D area A.B.C.D" "p-no-net"
    "R" "rl" "passive-interface IFACE" "p-quiet"
    "R" "rl" "passive-interface default" "p-quiet-all"
    "R" "rl" "no passive-interface IFACE" "p-no-quiet"
    "R" "rl" "no passive-interface default" "p-no-quiet-all"
    "R" "rl" "default-information originate" "p-default"
    "R" "rl" "default-information originate always" "p-default-always"
    "R" "rl" "no default-information originate" "p-no-default"
    "R" "rl" "redistribute static" "p-static"
    "R" "rl" "redistribute static subnets" "p-static"
    "R" "rl" "no redistribute static" "p-no-static"
    "R" "rl" "redistribute connected" "p-connected"
    "R" "rl" "redistribute connected subnets" "p-connected"
    "R" "rl" "no redistribute connected" "p-no-connected"
    "R" "rl" "log-adjacency-changes" "nothing"

    "V" "sl" "name WORD" "vname"
    "V" "sl" "no name" "no-vname"

    "I" "" "description LINE" "desc"
    "I" "" "no description" "no-desc"
    "I" "" "shutdown" "shut"
    "I" "" "no shutdown" "no-shut"
    "I" "" "ip address A.B.C.D A.B.C.D" "addr"
    "I" "" "ip address A.B.C.D A.B.C.D secondary" "addr2"
    "I" "" "no ip address" "no-addr"
    "I" "" "no ip address A.B.C.D A.B.C.D" "no-addr"
    "I" "" "no ip address A.B.C.D A.B.C.D secondary" "no-addr2"
    "I" "" "speed <10-1000>" "speed"
    "I" "" "speed auto" "speed-auto"
    "I" "" "no speed" "speed-auto"
    "I" "" "duplex auto" "dup-auto"
    "I" "" "duplex full" "dup-full"
    "I" "" "duplex half" "dup-half"
    "I" "" "no duplex" "dup-auto"
    "I" "r" "encapsulation dot1Q <1-4094>" "dot1q"
    "I" "r" "encapsulation dot1Q <1-4094> native" "dot1q-native"
    "I" "r" "no encapsulation dot1Q <1-4094>" "no-dot1q"
    "I" "l" "switchport" "sw-on"
    "I" "l" "no switchport" "sw-off"
    "I" "l" "switchport trunk encapsulation dot1q" "sw-encap"
    "I" "sl" "switchport mode access" "sw-access"
    "I" "sl" "switchport mode trunk" "sw-trunk"
    "I" "sl" "switchport mode dynamic auto" "sw-auto"
    "I" "sl" "switchport mode dynamic desirable" "sw-desirable"
    "I" "sl" "no switchport mode" "sw-auto"
    "I" "sl" "switchport nonegotiate" "sw-noneg"
    "I" "sl" "no switchport nonegotiate" "sw-neg"
    "I" "sl" "switchport access vlan <1-4094>" "sw-vlan"
    "I" "sl" "no switchport access vlan" "no-sw-vlan"
    "I" "sl" "switchport trunk native vlan <1-4094>" "sw-native"
    "I" "sl" "no switchport trunk native vlan" "no-sw-native"
    "I" "sl" "switchport trunk allowed vlan VLANS" "allow"
    "I" "sl" "switchport trunk allowed vlan add VLANS" "allow-add"
    "I" "sl" "switchport trunk allowed vlan remove VLANS" "allow-rem"
    "I" "sl" "switchport trunk allowed vlan except VLANS" "allow-exc"
    "I" "sl" "switchport trunk allowed vlan all" "allow-all"
    "I" "sl" "switchport trunk allowed vlan none" "allow-none"
    "I" "sl" "no switchport trunk allowed vlan" "allow-all"
    "I" "sl" "spanning-tree portfast" "p-edge"
    "I" "sl" "no spanning-tree portfast" "p-no-edge"
    "I" "sl" "spanning-tree cost <1-200000000>" "p-stp-cost"
    "I" "sl" "no spanning-tree cost" "p-no-stp-cost"
    "I" "sl" "spanning-tree port-priority <0-240>" "p-port-prio"
    "I" "sl" "no spanning-tree port-priority" "p-no-port-prio"
    "I" "rl" "ip ospf <1-65535> area <0-4294967295>" "p-if-area"
    "I" "rl" "ip ospf <1-65535> area A.B.C.D" "p-if-area"
    "I" "rl" "no ip ospf <1-65535> area <0-4294967295>" "p-if-no-area"
    "I" "rl" "no ip ospf <1-65535> area A.B.C.D" "p-if-no-area"
    "I" "rl" "ip ospf cost <1-65535>" "p-if-cost"
    "I" "rl" "no ip ospf cost" "p-if-no-cost"
    "I" "rl" "ip ospf priority <0-255>" "p-if-prio"
    "I" "rl" "no ip ospf priority" "p-if-no-prio"

    "C" "rl" "router bgp <1-4294967295>" "bg-on"
    "C" "rl" "no router bgp <1-4294967295>" "bg-off"
    "B" "rl" "bgp router-id A.B.C.D" "bg-id"
    "B" "rl" "no bgp router-id" "bg-no-id"
    "B" "rl" "no bgp router-id A.B.C.D" "bg-no-id"
    "B" "rl" "bgp log-neighbor-changes" "nothing"
    "B" "rl" "no bgp log-neighbor-changes" "nothing"
    "B" "rl" "neighbor A.B.C.D remote-as <1-4294967295>" "bg-peer"
    "B" "rl" "no neighbor A.B.C.D" "bg-no-peer"
    "B" "rl" "no neighbor A.B.C.D remote-as" "bg-no-peer"
    "B" "rl" "no neighbor A.B.C.D remote-as <1-4294967295>" "bg-no-peer"
    "B" "rl" "neighbor A.B.C.D description LINE" "bg-desc"
    "B" "rl" "no neighbor A.B.C.D description" "bg-no-desc"
    "B" "rl" "neighbor A.B.C.D shutdown" "bg-shut"
    "B" "rl" "no neighbor A.B.C.D shutdown" "bg-no-shut"
    "B" "rl" "neighbor A.B.C.D ebgp-multihop" "bg-hops"
    "B" "rl" "neighbor A.B.C.D ebgp-multihop <1-255>" "bg-hops"
    "B" "rl" "no neighbor A.B.C.D ebgp-multihop" "bg-no-hops"
    "B" "rl" "neighbor A.B.C.D update-source IFACE" "bg-source"
    "B" "rl" "no neighbor A.B.C.D update-source" "bg-no-source"
    "B" "rl" "neighbor A.B.C.D next-hop-self" "bg-self"
    "B" "rl" "no neighbor A.B.C.D next-hop-self" "bg-no-self"
    "B" "rl" "neighbor A.B.C.D weight <0-65535>" "bg-weight"
    "B" "rl" "no neighbor A.B.C.D weight" "bg-no-weight"
    "B" "rl" "neighbor A.B.C.D default-originate" "bg-default"
    "B" "rl" "no neighbor A.B.C.D default-originate" "bg-no-default"
    "B" "rl" "network A.B.C.D" "bg-net-class"
    "B" "rl" "network A.B.C.D mask A.B.C.D" "bg-net"
    "B" "rl" "no network A.B.C.D" "bg-no-net-class"
    "B" "rl" "no network A.B.C.D mask A.B.C.D" "bg-no-net"
    "B" "rl" "redistribute connected" "bg-connected"
    "B" "rl" "no redistribute connected" "bg-no-connected"
    "B" "rl" "redistribute static" "bg-static"
    "B" "rl" "no redistribute static" "bg-no-static"
    "B" "rl" "redistribute ospf <1-65535>" "bg-ospf"
    "B" "rl" "no redistribute ospf <1-65535>" "bg-no-ospf"
    "B" "rl" "neighbor A.B.C.D peer-group WORD" "bg-join"
    "B" "rl" "no neighbor A.B.C.D peer-group" "bg-no-join"
    "B" "rl" "no neighbor A.B.C.D peer-group WORD" "bg-no-join"
    "B" "rl" "neighbor A.B.C.D activate" "bg-on-peer"
    "B" "rl" "no neighbor A.B.C.D activate" "bg-no-on"
    "B" "rl" "neighbor A.B.C.D password LINE" "bg-key"
    "B" "rl" "no neighbor A.B.C.D password" "bg-no-key"
    "B" "rl" "neighbor A.B.C.D timers <0-65535> <0-65535>" "bg-timer"
    "B" "rl" "no neighbor A.B.C.D timers" "bg-no-timer"
    "B" "rl" "neighbor A.B.C.D soft-reconfiguration inbound" "bg-soft"
    "B" "rl" "no neighbor A.B.C.D soft-reconfiguration inbound" "bg-no-soft"
    "B" "rl" "neighbor A.B.C.D route-reflector-client" "bg-client"
    "B" "rl" "no neighbor A.B.C.D route-reflector-client" "bg-no-client"
    "B" "rl" "neighbor A.B.C.D route-map WORD in" "bg-min"
    "B" "rl" "no neighbor A.B.C.D route-map WORD in" "bg-no-min"
    "B" "rl" "neighbor A.B.C.D route-map WORD out" "bg-mout"
    "B" "rl" "no neighbor A.B.C.D route-map WORD out" "bg-no-mout"
    "B" "rl" "neighbor A.B.C.D prefix-list WORD in" "bg-pin"
    "B" "rl" "no neighbor A.B.C.D prefix-list WORD in" "bg-no-pin"
    "B" "rl" "neighbor A.B.C.D prefix-list WORD out" "bg-pout"
    "B" "rl" "no neighbor A.B.C.D prefix-list WORD out" "bg-no-pout"
    "B" "rl" "neighbor A.B.C.D send-community" "bg-comm"
    "B" "rl" "no neighbor A.B.C.D send-community" "bg-no-comm"
    "B" "rl" "neighbor A.B.C.D send-community both" "bg-comm"
    "B" "rl" "no neighbor A.B.C.D send-community both" "bg-no-comm"
    "B" "rl" "neighbor A.B.C.D send-community standard" "bg-comm"
    "B" "rl" "no neighbor A.B.C.D send-community standard" "bg-no-comm"
    "B" "rl" "neighbor A.B.C.D send-community extended" "bg-comm"
    "B" "rl" "no neighbor A.B.C.D send-community extended" "bg-no-comm"
    "B" "rl" "neighbor WORD peer-group" "bg-group"
    "B" "rl" "no neighbor WORD peer-group" "bg-no-group"
    "B" "rl" "neighbor WORD remote-as <1-4294967295>" "bg-peer"
    "B" "rl" "no neighbor WORD remote-as" "bg-no-peer"
    "B" "rl" "neighbor WORD description LINE" "bg-desc"
    "B" "rl" "no neighbor WORD description" "bg-no-desc"
    "B" "rl" "neighbor WORD shutdown" "bg-shut"
    "B" "rl" "no neighbor WORD shutdown" "bg-no-shut"
    "B" "rl" "neighbor WORD ebgp-multihop" "bg-hops"
    "B" "rl" "neighbor WORD ebgp-multihop <1-255>" "bg-hops"
    "B" "rl" "no neighbor WORD ebgp-multihop" "bg-no-hops"
    "B" "rl" "neighbor WORD update-source IFACE" "bg-source"
    "B" "rl" "no neighbor WORD update-source" "bg-no-source"
    "B" "rl" "neighbor WORD next-hop-self" "bg-self"
    "B" "rl" "no neighbor WORD next-hop-self" "bg-no-self"
    "B" "rl" "neighbor WORD weight <0-65535>" "bg-weight"
    "B" "rl" "no neighbor WORD weight" "bg-no-weight"
    "B" "rl" "neighbor WORD default-originate" "bg-default"
    "B" "rl" "no neighbor WORD default-originate" "bg-no-default"
    "B" "rl" "neighbor WORD activate" "bg-on-peer"
    "B" "rl" "no neighbor WORD activate" "bg-no-on"
    "B" "rl" "neighbor WORD password LINE" "bg-key"
    "B" "rl" "no neighbor WORD password" "bg-no-key"
    "B" "rl" "neighbor WORD timers <0-65535> <0-65535>" "bg-timer"
    "B" "rl" "no neighbor WORD timers" "bg-no-timer"
    "B" "rl" "neighbor WORD soft-reconfiguration inbound" "bg-soft"
    "B" "rl" "no neighbor WORD soft-reconfiguration inbound" "bg-no-soft"
    "B" "rl" "neighbor WORD route-reflector-client" "bg-client"
    "B" "rl" "no neighbor WORD route-reflector-client" "bg-no-client"
    "B" "rl" "neighbor WORD route-map WORD in" "bg-min"
    "B" "rl" "no neighbor WORD route-map WORD in" "bg-no-min"
    "B" "rl" "neighbor WORD route-map WORD out" "bg-mout"
    "B" "rl" "no neighbor WORD route-map WORD out" "bg-no-mout"
    "B" "rl" "neighbor WORD prefix-list WORD in" "bg-pin"
    "B" "rl" "no neighbor WORD prefix-list WORD in" "bg-no-pin"
    "B" "rl" "neighbor WORD prefix-list WORD out" "bg-pout"
    "B" "rl" "no neighbor WORD prefix-list WORD out" "bg-no-pout"
    "B" "rl" "neighbor WORD send-community" "bg-comm"
    "B" "rl" "no neighbor WORD send-community" "bg-no-comm"
    "B" "rl" "neighbor WORD send-community both" "bg-comm"
    "B" "rl" "no neighbor WORD send-community both" "bg-no-comm"
    "B" "rl" "neighbor WORD send-community standard" "bg-comm"
    "B" "rl" "no neighbor WORD send-community standard" "bg-no-comm"
    "B" "rl" "neighbor WORD send-community extended" "bg-comm"
    "B" "rl" "no neighbor WORD send-community extended" "bg-no-comm"
    "B" "rl" "address-family ipv4" "bg-af"
    "B" "rl" "address-family ipv4 unicast" "bg-af"
    "B" "rl" "exit-address-family" "bg-af-end"
    "B" "rl" "bgp default ipv4-unicast" "bg-no-quiet"
    "B" "rl" "no bgp default ipv4-unicast" "bg-quiet"
    "B" "rl" "timers bgp <0-65535> <0-65535>" "bg-timers"
    "B" "rl" "no timers bgp" "bg-no-timers"
    "B" "rl" "no auto-summary" "nothing"
    "B" "rl" "no synchronization" "nothing"
    "B" "rl" "aggregate-address A.B.C.D A.B.C.D" "bg-sum"
    "B" "rl" "aggregate-address A.B.C.D A.B.C.D summary-only" "bg-sum-only"
    "B" "rl" "no aggregate-address A.B.C.D A.B.C.D" "bg-no-sum"
    "B" "rl" "no aggregate-address A.B.C.D A.B.C.D summary-only" "bg-no-sum"
    "C" "rl" "ip prefix-list WORD permit PREFIX" "ru-pl-p"
    "C" "rl" "ip prefix-list WORD permit PREFIX le <0-32>" "ru-pl-pl"
    "C" "rl" "ip prefix-list WORD permit PREFIX ge <0-32>" "ru-pl-pg"
    "C" "rl" "ip prefix-list WORD permit PREFIX ge <0-32> le <0-32>" "ru-pl-pgl"
    "C" "rl" "ip prefix-list WORD deny PREFIX" "ru-pl-d"
    "C" "rl" "ip prefix-list WORD deny PREFIX le <0-32>" "ru-pl-dl"
    "C" "rl" "ip prefix-list WORD deny PREFIX ge <0-32>" "ru-pl-dg"
    "C" "rl" "ip prefix-list WORD deny PREFIX ge <0-32> le <0-32>" "ru-pl-dgl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX" "ru-pl-ps"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX le <0-32>" "ru-pl-psl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX ge <0-32>" "ru-pl-psg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX ge <0-32> le <0-32>" "ru-pl-psgl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX" "ru-pl-ds"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX le <0-32>" "ru-pl-dsl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX ge <0-32>" "ru-pl-dsg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX ge <0-32> le <0-32>" "ru-pl-dsgl"
    "C" "rl" "no ip prefix-list WORD" "ru-no-pl"
    "C" "rl" "no ip prefix-list WORD seq <1-4294967295>" "ru-no-pl-s"
    "C" "rl" "route-map WORD" "ru-map"
    "C" "rl" "route-map WORD permit" "ru-map-p"
    "C" "rl" "route-map WORD deny" "ru-map-d"
    "C" "rl" "route-map WORD permit <0-65535>" "ru-map-p"
    "C" "rl" "route-map WORD deny <0-65535>" "ru-map-d"
    "C" "rl" "no route-map WORD" "ru-no-map"
    "C" "rl" "no route-map WORD permit <0-65535>" "ru-no-map-s"
    "C" "rl" "no route-map WORD deny <0-65535>" "ru-no-map-s"
    "M" "rl" "match ip address WORD" "ru-list"
    "M" "rl" "no match ip address" "ru-no-list"
    "M" "rl" "no match ip address WORD" "ru-no-list"
    "M" "rl" "match ip address prefix-list WORD" "ru-prefix"
    "M" "rl" "no match ip address prefix-list" "ru-no-prefix"
    "M" "rl" "no match ip address prefix-list WORD" "ru-no-prefix"
    "M" "rl" "match interface IFACE" "ru-out"
    "M" "rl" "no match interface" "ru-no-out"
    "M" "rl" "set local-preference <0-4294967295>" "ru-pref"
    "M" "rl" "no set local-preference" "ru-no-pref"
    "M" "rl" "no set local-preference <0-4294967295>" "ru-no-pref"
    "M" "rl" "set metric <0-4294967295>" "ru-med"
    "M" "rl" "no set metric" "ru-no-med"
    "M" "rl" "no set metric <0-4294967295>" "ru-no-med"
    "M" "rl" "set weight <0-65535>" "ru-weight"
    "M" "rl" "no set weight" "ru-no-weight"
    "M" "rl" "no set weight <0-65535>" "ru-no-weight"
    "M" "rl" "set as-path prepend LINE" "ru-path"
    "M" "rl" "no set as-path prepend" "ru-no-path"
    "M" "rl" "no set as-path prepend LINE" "ru-no-path"
    "M" "rl" "set ip next-hop A.B.C.D" "ru-hop"
    "M" "rl" "no set ip next-hop" "ru-no-hop"
    "M" "rl" "no set ip next-hop A.B.C.D" "ru-no-hop"
    "P" "rl" "clear ip bgp *" "nothing"
    "P" "rl" "clear ip bgp * in" "nothing"
    "P" "rl" "clear ip bgp * out" "nothing"
    "P" "rl" "clear ip bgp * soft" "nothing"
    "P" "rl" "clear ip bgp * soft in" "nothing"
    "P" "rl" "clear ip bgp * soft out" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D in" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D out" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D soft" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D soft in" "nothing"
    "P" "rl" "clear ip bgp A.B.C.D soft out" "nothing"
    "UP" "rl" "show ip bgp neighbors" "sb-nei"
    "UP" "rl" "show ip bgp neighbors A.B.C.D" "sb-nei"
    "UP" "rl" "show ip bgp neighbors A.B.C.D advertised-routes" "sb-adv"
    "UP" "rl" "show ip bgp neighbors A.B.C.D routes" "sb-routes"
    "UP" "rl" "show ip bgp neighbors A.B.C.D received-routes" "sb-rec"
    "UP" "rl" "show ip bgp A.B.C.D" "sb-net"
    "UP" "rl" "show ip bgp PREFIX" "sb-net"
    "UP" "rl" "show bgp ipv4 unicast" "sb-table"
    "UP" "rl" "show bgp ipv4 unicast summary" "sb-sum"
    "UP" "rl" "show bgp ipv4 unicast neighbors" "sb-nei"
    "UP" "rl" "show bgp ipv4 unicast neighbors A.B.C.D" "sb-nei"
    "UP" "rl" "show bgp" "sb-table"
    "UP" "rl" "show bgp summary" "sb-sum"
    "UP" "rl" "show bgp neighbors" "sb-nei"
    "UP" "rl" "show bgp neighbors A.B.C.D" "sb-nei"
    "UP" "rl" "show bgp all summary" "sb-sum"
    "UP" "rl" "show ip prefix-list" "rs-prefix"
    "UP" "rl" "show ip prefix-list WORD" "rs-prefix"
    "UP" "rl" "show route-map" "rs-map"
    "UP" "rl" "show route-map WORD" "rs-map"
    "UP" "rl" "show ip bgp" "sb-table"
    "UP" "rl" "show ip bgp summary" "sb-sum"
    "UP" "rl" "show ip route bgp" "sh-route-b"
    "I" "rl" "vrrp <1-255> ip A.B.C.D" "vr-ip"
    "I" "rl" "no vrrp <1-255> ip" "vr-no-ip"
    "I" "rl" "no vrrp <1-255> ip A.B.C.D" "vr-no-ip"
    "I" "rl" "vrrp <1-255> priority <1-254>" "vr-prio"
    "I" "rl" "no vrrp <1-255> priority" "vr-no-prio"
    "I" "rl" "no vrrp <1-255> priority <1-254>" "vr-no-prio"
    "I" "rl" "vrrp <1-255> preempt" "vr-preempt"
    "I" "rl" "no vrrp <1-255> preempt" "vr-no-preempt"
    "I" "rl" "no vrrp <1-255>" "vr-no-group"
    "I" "rl" "standby ip A.B.C.D" "vr-s-0-ip"
    "I" "rl" "standby priority <0-255>" "vr-s-0-prio"
    "I" "rl" "standby preempt" "vr-s-0-preempt"
    "I" "rl" "standby version <1-2>" "nothing"
    "I" "rl" "standby <0-255> ip A.B.C.D" "vr-s-ip"
    "I" "rl" "no standby <0-255> ip" "vr-s-no-ip"
    "I" "rl" "no standby <0-255> ip A.B.C.D" "vr-s-no-ip"
    "I" "rl" "standby <0-255> priority <0-255>" "vr-s-prio"
    "I" "rl" "no standby <0-255> priority" "vr-s-no-prio"
    "I" "rl" "no standby <0-255> priority <0-255>" "vr-s-no-prio"
    "I" "rl" "standby <0-255> preempt" "vr-s-preempt"
    "I" "rl" "no standby <0-255> preempt" "vr-s-no-preempt"
    "I" "rl" "no standby <0-255>" "vr-s-no-group"
    "UP" "" "ping X:X::X" "s6-ping"
    "P" "" "ping X:X::X repeat <1-1000>" "s6-ping"
    "UP" "" "ping ipv6 X:X::X" "s6-ping"
    "P" "" "ping ipv6 X:X::X repeat <1-1000>" "s6-ping"
    "UP" "" "traceroute X:X::X" "s6-trace"
    "UP" "" "traceroute ipv6 X:X::X" "s6-trace"
    "UP" "" "show ipv6 interface brief" "s6-brief"
    "UP" "" "show ipv6 interface" "s6-if"
    "UP" "" "show ipv6 interface IFACE" "s6-if"
    "UP" "" "show ipv6 route" "s6-route"
    "UP" "" "show ipv6 neighbors" "s6-near"
    "UP" "rl" "show ipv6 ospf neighbor" "s6-ospf-near"
    "P" "" "clear ipv6 neighbors" "s6-clear"
    "C" "rl" "ipv6 unicast-routing" "v6-routing"
    "C" "rl" "no ipv6 unicast-routing" "v6-no-routing"
    "C" "rl" "ipv6 route X:X::X/N X:X::X" "v6-r-v"
    "C" "rl" "ipv6 route X:X::X/N X:X::X <1-254>" "v6-r-vd"
    "C" "rl" "no ipv6 route X:X::X/N X:X::X" "v6-no-r-v"
    "C" "rl" "no ipv6 route X:X::X/N X:X::X <1-254>" "v6-no-r-vd"
    "C" "rl" "ipv6 route X:X::X/N IFACE" "v6-r-o"
    "C" "rl" "ipv6 route X:X::X/N IFACE <1-254>" "v6-r-od"
    "C" "rl" "no ipv6 route X:X::X/N IFACE" "v6-no-r-o"
    "C" "rl" "no ipv6 route X:X::X/N IFACE <1-254>" "v6-no-r-od"
    "C" "rl" "ipv6 route X:X::X/N IFACE X:X::X" "v6-r-ov"
    "C" "rl" "ipv6 route X:X::X/N IFACE X:X::X <1-254>" "v6-r-ovd"
    "C" "rl" "no ipv6 route X:X::X/N IFACE X:X::X" "v6-no-r-ov"
    "C" "rl" "no ipv6 route X:X::X/N IFACE X:X::X <1-254>" "v6-no-r-ovd"
    "C" "rl" "no ipv6 route X:X::X/N" "v6-no-r-"
    "C" "rl" "ipv6 router ospf <1-65535>" "v6-ospf"
    "C" "rl" "no ipv6 router ospf <1-65535>" "v6-no-ospf"
    "X" "" "router-id A.B.C.D" "v6x-id"
    "X" "" "no router-id" "v6x-no-id"
    "X" "" "no router-id A.B.C.D" "v6x-no-id"
    "X" "" "default-information originate" "v6x-default"
    "X" "" "default-information originate always" "v6x-always"
    "X" "" "no default-information originate" "v6x-no-default"
    "X" "" "no default-information originate always" "v6x-no-default"
    "X" "" "redistribute static" "v6x-static"
    "X" "" "no redistribute static" "v6x-no-static"
    "X" "" "redistribute connected" "v6x-connected"
    "X" "" "no redistribute connected" "v6x-no-connected"
    "X" "" "passive-interface IFACE" "v6x-quiet"
    "X" "" "no passive-interface IFACE" "v6x-no-quiet"
    "I" "" "ipv6 enable" "v6i-on"
    "I" "" "no ipv6 enable" "v6i-no-on"
    "I" "" "ipv6 address X:X::X/N" "v6i-addr"
    "I" "" "no ipv6 address X:X::X/N" "v6i-no-addr"
    "I" "" "ipv6 address X:X::X/N eui-64" "v6i-eui"
    "I" "" "no ipv6 address X:X::X/N eui-64" "v6i-no-eui"
    "I" "" "ipv6 address X:X::X link-local" "v6i-local"
    "I" "" "no ipv6 address X:X::X link-local" "v6i-no-local"
    "I" "" "ipv6 address autoconfig" "v6i-auto"
    "I" "" "no ipv6 address autoconfig" "v6i-no-auto"
    "I" "" "no ipv6 address" "v6i-none"
    "I" "rl" "ipv6 nd ra suppress" "v6i-quiet"
    "I" "rl" "ipv6 nd ra suppress all" "v6i-quiet"
    "I" "rl" "no ipv6 nd ra suppress" "v6i-speak"
    "I" "rl" "no ipv6 nd ra suppress all" "v6i-speak"
    "I" "rl" "ipv6 ospf <1-65535> area <0-4294967295>" "v6i-area"
    "I" "rl" "ipv6 ospf <1-65535> area A.B.C.D" "v6i-area"
    "I" "rl" "no ipv6 ospf <1-65535> area <0-4294967295>" "v6i-no-area"
    "I" "rl" "no ipv6 ospf <1-65535> area A.B.C.D" "v6i-no-area"
    "I" "rl" "ipv6 ospf cost <1-65535>" "v6i-cost"
    "I" "rl" "no ipv6 ospf cost" "v6i-no-cost"
    "I" "rl" "no ipv6 ospf cost <1-65535>" "v6i-no-cost"
    "UP" "rl" "show vrrp" "sh-vrrp"
    "UP" "rl" "show vrrp brief" "sh-vrrp-brief"
    "UP" "rl" "show standby" "sh-standby"
    "UP" "rl" "show standby brief" "sh-standby-brief"
    "I" "rl" "tunnel source A.B.C.D" "tn-src"
    "I" "rl" "tunnel source IFACE" "tn-src-if"
    "I" "rl" "no tunnel source" "tn-no-src"
    "I" "rl" "no tunnel source A.B.C.D" "tn-no-src"
    "I" "rl" "tunnel destination A.B.C.D" "tn-dst"
    "I" "rl" "no tunnel destination" "tn-no-dst"
    "I" "rl" "no tunnel destination A.B.C.D" "tn-no-dst"
    "I" "rl" "tunnel mode gre ip" "tn-gre"
    "I" "rl" "tunnel mode ipsec ipv4" "tn-ipsec"
    "I" "rl" "no tunnel mode" "tn-no-mode"
    "I" "rl" "tunnel protection ipsec profile WORD" "tn-guard"
    "I" "rl" "no tunnel protection ipsec profile" "tn-no-guard"
    "I" "rl" "no tunnel protection ipsec profile WORD" "tn-no-guard"
    "C" "rl" "crypto isakmp enable" "nothing"
    "C" "rl" "crypto isakmp policy <1-10000>" "vp-ike"
    "C" "rl" "no crypto isakmp policy <1-10000>" "vp-no-ike"
    "C" "rl" "crypto isakmp key WORD address A.B.C.D" "vp-key"
    "C" "rl" "crypto isakmp key WORD address A.B.C.D A.B.C.D" "vp-key"
    "C" "rl" "no crypto isakmp key WORD address A.B.C.D" "vp-no-key"
    "C" "rl" "no crypto isakmp key WORD address A.B.C.D A.B.C.D" "vp-no-key"
    "C" "rl" "crypto ipsec transform-set WORD LINE" "vp-set"
    "C" "rl" "no crypto ipsec transform-set WORD" "vp-no-set"
    "C" "rl" "crypto ipsec profile WORD" "vp-profile"
    "C" "rl" "no crypto ipsec profile WORD" "vp-no-profile"
    "K" "rl" "encryption aes" "vk-aes"
    "K" "rl" "encryption aes <128-256>" "vk-aes"
    "K" "rl" "encryption 3des" "vk-3des"
    "K" "rl" "encryption des" "vk-des"
    "K" "rl" "hash WORD" "vk-hash"
    "K" "rl" "authentication pre-share" "nothing"
    "K" "rl" "group <1-24>" "vk-group"
    "K" "rl" "lifetime <60-86400>" "nothing"
    "T" "rl" "mode transport" "vt-transport"
    "T" "rl" "mode tunnel" "vt-tunnel"
    "Y" "rl" "set transform-set WORD" "vy-set"
    "Y" "rl" "no set transform-set" "vy-no-set"
    "Y" "rl" "no set transform-set WORD" "vy-no-set"
    "Y" "rl" "set pfs WORD" "vy-pfs"
    "Y" "rl" "no set pfs" "vy-no-pfs"
    "UP" "rl" "show crypto isakmp sa" "vs-ike"
    "UP" "rl" "show crypto ipsec sa" "vs-esp"
};

/// What can be set at a neighbour on a real device but not here.
const PEER_LATER: &str = "advertisement-interval allowas-in distribute-list fall-over filter-list inherit local-as maximum-prefix \
                          remove-private-as send-label translate-update ttl-security unsuppress-map version";
/// Commands of real devices that this version does not simulate, by the mode they start in.
static LATER: &[(&str, &str)] = &[
    ("P", "debug undebug delete dir boot archive copy telnet ssh clock test monitor vtp"),
    ("UP", "show telnet ssh"),
    ("C", "aaa access-list alias arp archive boot class-map clock control-plane crypto dot1x enable errdisable event \
           ip ipv6 key logging login mac monitor ntp policy-map port-channel privilege qos radius router \
           license mls multilink platform redundancy scheduler security service snmp-server spanning-tree standby system \
           tacacs track username vtp"),
    ("I", "arp bandwidth carrier-delay channel-group channel-protocol clock crypto delay encapsulation glbp ip ipv6 \
           keepalive load-interval mdix media-type mls mtu negotiation ntp power service-policy snmp spanning-tree \
           storm-control switchport tunnel vrf"),
    ("I", "standby vrrp"),
    ("B", "address-family aggregate-address auto-summary bgp distance maximum-paths neighbor redistribute synchronization table-map timers"),
    ("R", "address-family area auto-cost bfd capability compatible default-metric discard-route distance distribute-list ignore interface-id \
           ispf limit max-lsa max-metric maximum-paths neighbor nsf queue-depth redistribute shutdown summary-address timers traffic-share"),
];

/// Sections whose lines belong to them.
static SECTIONS: &[(&str, &str)] = &[
    ("line", "config-line"),
    ("router eigrp", "config-router"),
    ("router isis", "config-router"),
    ("router rip", "config-router"),
    ("ip dhcp pool", "dhcp-config"),
    ("ip access-list", "config-ext-nacl"),
    ("class-map", "config-cmap"),
    ("policy-map", "config-pmap"),
    ("crypto", "config-crypto"),
];

/// Known top-level words of `show`, to tell "not yet" from "wrong".
const SHOW_LATER: &str = "access-lists adjacency authentication boot controllers crypto debugging dtp env etherchannel \
    flash: interfaces inventory ip ipv6 logging mac memory monitor ntp platform port-security power privilege processes \
    protocols sdm sessions snmp spanning-tree ssh tcp tech-support terminal track users vtp";

pub const NOT_YET: &str = "% netzy does not simulate this command yet.";

pub(crate) fn starts(words: &str, typed: &str) -> bool {
    let t = typed.to_lowercase();
    words.split_whitespace().any(|w| w == t || (t.len() >= 3 && w.starts_with(&t)))
}

pub fn prompt(d: &Device, s: &Session) -> String {
    if s.banner.is_some() {
        return String::new();
    }
    let h: String = d.hostname.chars().take(20).collect();
    if d.vendor == Vendor::Arista {
        let short = |v: &[String]| if v.len() > 1 { format!("{}-{}", Device::short(&v[0]), Device::short(&v[v.len() - 1]).trim_start_matches(|c: char| c.is_alphabetic())) } else { Device::short(&v[0]) };
        match &s.at {
            At::If(v) => return format!("{h}(config-if-{})#", short(v)),
            At::Vlan(v) => return format!("{h}(config-vlan-{})#", v[0]),
            At::Router(_) => return format!("{h}(config-router-ospf)#"),
            At::Igp(p, _) => return format!("{h}(config-router-{})#", p.name()),
            At::Bgp(_) => return format!("{h}(config-router-bgp{})#", if s.path.is_empty() { "" } else { "-af" }),
            At::Map(n, _) => return format!("{h}(config-route-map-{n})#"),
            At::Ospf6(_) => return format!("{h}(config-ospfv3)#"),
            At::Gate(..) => return format!("{h}(config-if-vrrp)#"),
            At::Acl(n) => return format!("{h}(config-{}acl-{n})#", if d.acls.get(n).is_some_and(|a| a.basic) { "std-" } else { "" }),
            At::Pool(n) => return if n.is_empty() { format!("{h}(config-dhcp-server)#") } else { format!("{h}(config-dhcp-server-subnet)#") },
            _ => {}
        }
    }
    if d.vendor.is_kin() {
        if let Some(p) = crate::kin::prompt(d, s, &h) {
            return p;
        }
    }
    if d.vendor == Vendor::Aruba {
        match &s.at {
            At::User => return format!("{h}#"),
            At::If(v) => return format!("{h}(config-{})#", if v[0].starts_with("vlan") { "if-vlan" } else if v[0].starts_with("loop") { "loopback-if" } else if v[0].contains('.') { "subif" } else { "if" }),
            At::Vlan(v) => return format!("{h}(config-vlan-{})#", v[0]),
            At::Router(n) => return format!("{h}(config-ospf-{n})#"),
            At::Igp(p, n) => return format!("{h}(config-{}-{n})#", p.name()),
            At::Acl(_) => return format!("{h}(config-acl-ip)#"),
            At::Pool(n) => return if n.is_empty() { format!("{h}(config-dhcp-server)#") } else { format!("{h}(config-dhcp-server-pool)#") },
            _ => {}
        }
    }
    match &s.at {
        At::User => format!("{h}>"),
        At::Priv => format!("{h}#"),
        At::Config => format!("{h}(config)#"),
        At::If(v) if v.len() > 1 => format!("{h}(config-if-range)#"),
        At::If(v) if v.iter().any(|n| n.contains('.')) => format!("{h}(config-subif)#"),
        At::If(_) => format!("{h}(config-if)#"),
        At::Vlan(_) => format!("{h}(config-vlan)#"),
        At::Bgp(_) if !s.path.is_empty() => format!("{h}(config-router-af)#"),
        At::Router(_) | At::Bgp(_) | At::Area(..) | At::Igp(..) => format!("{h}(config-router)#"),
        At::Gate(..) => format!("{h}(config-if-vrrp)#"),
        At::Ospf6(_) => format!("{h}({})#", if d.vendor == Vendor::Cisco { "config-rtr" } else { "config-router-ospf3" }),
        At::Acl(n) => format!("{h}(config-{}-nacl)#", if d.acls.get(n).is_some_and(|a| a.basic) { "std" } else { "ext" }),
        At::Pool(_) => format!("{h}(dhcp-config)#"),
        At::Map(..) => format!("{h}(config-route-map)#"),
        At::Acl6(_) => format!("{h}(config-ipv6-acl)#"),
        At::Vpn(c, _) if d.vendor == Vendor::Arista => format!("{h}(config-ipsec{})#", match c { 'K' => "-ike", 'T' => "-sa", 'Y' => "-profile", _ => "" }),
        At::Vpn(c, _) => format!("{h}({})#", match c { 'K' => "config-isakmp", 'T' => "cfg-crypto-trans", _ => "ipsec-profile" }),
        At::Kin(..) => format!("{h}(config)#"),
        At::Skip(p) => format!("{h}({p})#"),
    }
}

fn letter(at: &At) -> char {
    match at {
        At::User => 'U',
        At::Priv => 'P',
        At::Config | At::Skip(_) => 'C',
        At::If(_) => 'I',
        At::Vlan(_) => 'V',
        At::Router(_) | At::Area(..) => 'R',
        At::Acl(_) => 'L',
        At::Pool(_) => 'D',
        At::Map(..) => 'M',
        At::Acl6(_) => '9',
        At::Bgp(_) => 'B',
        At::Ospf6(_) => 'X',
        At::Gate(..) => 'G',
        At::Vpn(c, _) | At::Kin(c, _) => *c,
        At::Igp(p, _) => crate::igp::letter(*p),
    }
}

/// What Arista EOS says differently, and what it does not have.
pub(crate) static ARISTA: &[Cmd] = crate::commands! {
    "B" "rl" "aggregate-address PREFIX" "bg-sum-p"
    "B" "rl" "aggregate-address PREFIX summary-only" "bg-sum-p-only"
    "B" "rl" "no aggregate-address PREFIX" "bg-no-sum-p"
    "B" "rl" "neighbor WORD peer group" "bg-group"
    "B" "rl" "no neighbor WORD peer group" "bg-no-group"
    "B" "rl" "neighbor A.B.C.D peer group WORD" "bg-join"
    "B" "rl" "no neighbor A.B.C.D peer group" "bg-no-join"
    "B" "rl" "no neighbor A.B.C.D peer group WORD" "bg-no-join"
    "I" "rl" "ipv6 nd ra disabled" "v6i-quiet"
    "I" "rl" "no ipv6 nd ra disabled" "v6i-speak"
    "C" "" "ip access-list WORD" "acl-ext"
    "C" "" "no ip access-list WORD" "acl-no"
    "P" "" "clear ip access-lists counters" "acl-clear"
    "C" "" "dhcp server" "sv-server"
    "C" "" "no dhcp server" "sv-no-server"
    "D" "" "subnet PREFIX" "sv-subnet"
    "D" "" "no subnet PREFIX" "sv-no-subnet"
    "D" "" "range A.B.C.D A.B.C.D" "sv-range"
    "D" "" "no range A.B.C.D A.B.C.D" "sv-no-range"
    "D" "" "default-gateway A.B.C.D" "sv-gw"
    "D" "" "no default-gateway" "sv-no-gw"
    "D" "" "dns server A.B.C.D" "sv-dns"
    "D" "" "dns server A.B.C.D A.B.C.D" "sv-dns"
    "D" "" "no dns server" "sv-no-dns"
    "I" "" "dhcp server ipv4" "sv-serve"
    "I" "" "no dhcp server ipv4" "sv-no-serve"
    "I" "rl" "ip nat source static A.B.C.D A.B.C.D" "dr-1"
    "I" "rl" "no ip nat source static A.B.C.D A.B.C.D" "dr-no-1"
    "I" "rl" "ip nat source static A.B.C.D <1-65535> A.B.C.D <1-65535> protocol tcp" "dr-t"
    "I" "rl" "ip nat source static A.B.C.D <1-65535> A.B.C.D <1-65535> protocol udp" "dr-u"
    "I" "rl" "no ip nat source static A.B.C.D <1-65535> A.B.C.D <1-65535> protocol tcp" "dr-no-t"
    "I" "rl" "no ip nat source static A.B.C.D <1-65535> A.B.C.D <1-65535> protocol udp" "dr-no-u"
    "UP" "" "show port-channel summary" "ld-show"
    "UP" "" "show port-channel dense" "ld-show"
    "I" "rl" "ip nat source dynamic access-list WORD overload" "sv-out"
    "I" "rl" "no ip nat source dynamic access-list WORD" "sv-no-out"
    "I" "rl" "no ip nat source dynamic access-list WORD overload" "sv-no-out"
    "UP" "" "show dhcp server leases" "sv-show-lease"
    "UP" "" "show dhcp server" "sv-show-pool"
    "UP" "rl" "show ip nat translation" "sv-show-nat"
    "P" "rl" "clear ip nat translation" "sv-clear-nat"
    "P" "" "clear dhcp server leases" "sv-clear-lease"
    "UP" "" "show spanning-tree root" "later"
    "C" "" "configure" "nothing"
    "P" "" "configure" "conf"
    "P" "" "copy running-config startup-config force" "save"
    "C" "" "banner motd" "banner-eof"
    "C" "" "ip route PREFIX A.B.C.D" "route-via-p"
    "C" "" "ip route PREFIX A.B.C.D <1-255>" "route-via-p"
    "C" "" "ip route PREFIX A.B.C.D name WORD" "route-via-name-p"
    "C" "" "ip route PREFIX A.B.C.D <1-255> name WORD" "route-via-name-p"
    "C" "" "ip route PREFIX IFACE" "route-out-p"
    "C" "" "ip route PREFIX IFACE <1-255>" "route-out-p"
    "C" "" "ip route PREFIX IFACE A.B.C.D" "route-both-p"
    "C" "" "ip route PREFIX IFACE A.B.C.D <1-255>" "route-both-p"
    "C" "" "no ip route PREFIX" "no-route-p"
    "C" "" "no ip route PREFIX A.B.C.D" "no-route-via-p"
    "C" "" "no ip route PREFIX A.B.C.D <1-255>" "no-route-via-p"
    "C" "" "no ip route PREFIX IFACE" "no-route-out-p"
    "C" "" "no ip route PREFIX IFACE <1-255>" "no-route-out-p"
    "C" "" "no ip route PREFIX IFACE A.B.C.D" "no-route-out-p"
    "C" "sl" "spanning-tree mode mstp" "p-stp-mode-mstp"
    "C" "sl" "spanning-tree mode rstp" "p-stp-mode-rstp"
    "C" "sl" "spanning-tree mode none" "p-stp-off"
    "C" "sl" "no spanning-tree mode" "p-stp-mode-mstp"
    "C" "sl" "spanning-tree mst <0-0> priority <0-61440>" "p-stp-prio"
    "C" "sl" "no spanning-tree mst <0-0> priority" "p-stp-no-prio"
    "C" "sl" "spanning-tree priority <0-61440>" "p-stp-prio"
    "C" "sl" "no spanning-tree priority" "p-stp-no-prio"
    "C" "sl" "spanning-tree root primary" "p-stp-root1"
    "C" "sl" "spanning-tree root secondary" "p-stp-root2"
    "R" "rl" "network PREFIX area <0-4294967295>" "p-net-p"
    "R" "rl" "network PREFIX area A.B.C.D" "p-net-p"
    "R" "rl" "no network PREFIX area <0-4294967295>" "p-no-net-p"
    "R" "rl" "no network PREFIX area A.B.C.D" "p-no-net-p"
    "I" "" "ip address PREFIX" "addr-p"
    "I" "" "ip address PREFIX secondary" "addr2-p"
    "I" "" "no ip address PREFIX" "no-addr-p"
    "I" "" "no ip address PREFIX secondary" "no-addr2-p"
    "I" "r" "encapsulation dot1q vlan <1-4094>" "dot1q"
    "I" "r" "no encapsulation dot1q vlan" "no-dot1q"
    "I" "r" "no switchport" "nothing"
    "I" "rl" "ip ospf area <0-4294967295>" "p-if-area1"
    "I" "rl" "ip ospf area A.B.C.D" "p-if-area1"
    "I" "rl" "no ip ospf area" "p-if-no-area1"
    "I" "rl" "no ip ospf area <0-4294967295>" "p-if-no-area1"
    "I" "rl" "no ip ospf area A.B.C.D" "p-if-no-area1"
    "B" "rl" "router-id A.B.C.D" "bg-id"
    "B" "rl" "no router-id" "bg-no-id"
    "B" "rl" "network PREFIX" "bg-net-p"
    "B" "rl" "no network PREFIX" "bg-no-net-p"
    "B" "rl" "redistribute ospf" "bg-ospf"
    "B" "rl" "no redistribute ospf" "bg-no-ospf"
    "I" "rl" "tunnel mode ipsec" "tn-ipsec"
    "I" "rl" "tunnel ipsec profile WORD" "tn-guard"
    "I" "rl" "no tunnel ipsec profile" "tn-no-guard"
    "I" "rl" "no tunnel ipsec profile WORD" "tn-no-guard"
    "C" "rl" "ip security" "vp-sec"
    "C" "rl" "no ip security" "vp-no-sec"
    "O" "rl" "ike policy WORD" "vp-ike-name"
    "O" "rl" "no ike policy WORD" "vp-no-ike-name"
    "O" "rl" "sa policy WORD" "vp-set"
    "O" "rl" "no sa policy WORD" "vp-no-set"
    "O" "rl" "profile WORD" "vp-profile"
    "O" "rl" "no profile WORD" "vp-no-profile"
    "K" "rl" "version 1" "nothing"
    "K" "rl" "authentication pre-shared" "nothing"
    "K" "rl" "integrity WORD" "vk-hash"
    "K" "rl" "encryption WORD" "vk-enc"
    "K" "rl" "dh-group <1-24>" "vk-group"
    "K" "rl" "ike-lifetime <1-24>" "nothing"
    "T" "rl" "esp integrity WORD" "vt-hash"
    "T" "rl" "esp encryption WORD" "vt-enc"
    "T" "rl" "pfs dh-group <1-24>" "vt-pfs"
    "T" "rl" "no pfs" "vt-no-pfs"
    "T" "rl" "no pfs dh-group" "vt-no-pfs"
    "Y" "rl" "ike-policy WORD" "vy-ike"
    "Y" "rl" "no ike-policy" "vy-no-ike"
    "Y" "rl" "sa-policy WORD" "vy-set"
    "Y" "rl" "no sa-policy" "vy-no-set"
    "Y" "rl" "connection start" "nothing"
    "Y" "rl" "connection add" "nothing"
    "Y" "rl" "dpd <1-50> <10-3600> clear" "nothing"
    "Y" "rl" "dpd <1-50> <10-3600> hold" "nothing"
    "Y" "rl" "dpd <1-50> <10-3600> restart" "nothing"
    "T" "rl" "sa lifetime <1-24>" "nothing"
    "Y" "rl" "shared-key WORD" "vy-key"
    "Y" "rl" "shared-key 0 WORD" "vy-key"
    "Y" "rl" "no shared-key" "vy-no-key"
    "Y" "rl" "mode transport" "vy-transport"
    "Y" "rl" "mode tunnel" "vy-tunnel"
    "UP" "rl" "show ip security connection" "vs-esp"
    "UP" "rl" "show ip security security-association" "vs-esp"
    "I" "rl" "tunnel mode gre" "tn-gre"
    "I" "rl" "tunnel source interface IFACE" "tn-src-if"
    "I" "rl" "vrrp <1-255> ipv4 A.B.C.D" "vr-ip"
    "I" "rl" "no vrrp <1-255> ipv4" "vr-no-ip"
    "I" "rl" "no vrrp <1-255> ipv4 A.B.C.D" "vr-no-ip"
    "I" "rl" "vrrp <1-255> priority-level <1-254>" "vr-prio"
    "I" "rl" "no vrrp <1-255> priority-level" "vr-no-prio"
    "I" "rl" "no vrrp <1-255> priority-level <1-254>" "vr-no-prio"
};
/// Aruba AOS-CX: every port and address is written its own way, OSPF is said at the interface.
static ARUBA: &[Cmd] = crate::commands! {
    "C" "" "access-list ip WORD" "acl-ext"
    "C" "" "no access-list ip WORD" "acl-no"
    "C" "rl" "ipv6 route X:X::X/N X:X::X distance <1-255>" "v6-r-vd"
    "C" "rl" "no ipv6 route X:X::X/N X:X::X distance <1-255>" "v6-no-r-vd"
    "C" "rl" "ipv6 route X:X::X/N IFACE distance <1-255>" "v6-r-od"
    "C" "rl" "no ipv6 route X:X::X/N IFACE distance <1-255>" "v6-no-r-od"
    "C" "rl" "ipv6 route X:X::X/N nullroute" "v6-r-z"
    "C" "rl" "no ipv6 route X:X::X/N nullroute" "v6-no-r-z"
    "C" "rl" "router ospfv3 <1-65535>" "v6-ospf"
    "C" "rl" "no router ospfv3 <1-65535>" "v6-no-ospf"
    "X" "" "area <0-4294967295>" "nothing"
    "X" "" "area A.B.C.D" "nothing"
    "I" "" "ipv6 address link-local" "v6i-on"
    "I" "" "no ipv6 address link-local" "v6i-no-on"
    "I" "rl" "no ipv6 nd suppress-ra" "v6i-speak"
    "I" "rl" "ipv6 nd suppress-ra" "v6i-quiet"
    "I" "rl" "ipv6 ospfv3 <1-65535> area <0-4294967295>" "v6i-area"
    "I" "rl" "ipv6 ospfv3 <1-65535> area A.B.C.D" "v6i-area"
    "I" "rl" "no ipv6 ospfv3 <1-65535> area <0-4294967295>" "v6i-no-area"
    "I" "rl" "no ipv6 ospfv3 <1-65535> area A.B.C.D" "v6i-no-area"
    "I" "rl" "ipv6 ospfv3 passive" "v6i-ifquiet"
    "I" "rl" "no ipv6 ospfv3 passive" "v6i-no-ifquiet"
    "I" "rl" "ipv6 ospfv3 cost <1-65535>" "v6i-cost"
    "I" "rl" "no ipv6 ospfv3 cost" "v6i-no-cost"
    "UP" "rl" "show ipv6 ospfv3 neighbors" "s6-ospf-near"
    "I" "" "apply access-list ip WORD in" "acl-in"
    "I" "" "apply access-list ip WORD out" "acl-out"
    "I" "" "apply access-list ip WORD routed-in" "acl-in"
    "I" "" "apply access-list ip WORD routed-out" "acl-out"
    "I" "" "no apply access-list ip WORD in" "acl-no-in"
    "I" "" "no apply access-list ip WORD out" "acl-no-out"
    "I" "" "no apply access-list ip WORD routed-in" "acl-no-in"
    "I" "" "no apply access-list ip WORD routed-out" "acl-no-out"
    "UP" "" "show access-list" "acl-show"
    "UP" "" "show access-list ip WORD" "acl-show"
    "P" "" "clear access-list hitcounts all" "acl-clear"
    "C" "" "dhcp-server vrf WORD" "sv-server-vrf"
    "C" "" "no dhcp-server vrf WORD" "sv-no-server"
    "D" "" "pool WORD" "sv-pool"
    "D" "" "no pool WORD" "sv-no-pool"
    "D" "" "enable" "sv-on"
    "D" "" "disable" "sv-off"
    "D" "" "no enable" "sv-off"
    "D" "" "range A.B.C.D A.B.C.D" "sv-range"
    "D" "" "range A.B.C.D A.B.C.D prefix-len <1-30>" "sv-range-len"
    "D" "" "no range A.B.C.D A.B.C.D" "sv-no-range"
    "D" "" "no range A.B.C.D A.B.C.D prefix-len <1-30>" "sv-no-range"
    "UP" "" "show dhcp-server leases" "sv-show-lease"
    "UP" "" "show dhcp-server" "sv-show-pool"
    "P" "" "clear dhcp-server leases" "sv-clear-lease"
    "P" "" "configure" "conf"
    "UP" "" "no page" "nothing"
    "UP" "" "page" "nothing"
    "UP" "" "show interface brief" "ar-brief"
    "UP" "" "show interface" "ar-int"
    "UP" "" "show interface IFACE" "ar-int"
    "P" "" "enable" "nothing"
    "UP" "sl" "show vlan" "ar-vlan"
    "UP" "sl" "show vlan <1-4094>" "ar-vlan"
    "UP" "sl" "show mac-address-table" "ar-mac"
    "UP" "" "show arp" "ar-arp"
    "UP" "" "show lldp neighbor-info" "ar-lldp"
    "C" "" "lldp" "ll-on"
    "C" "" "no lldp" "ll-off"
    "UP" "rl" "show bgp ipv4 unicast" "sb-table"
    "UP" "rl" "show bgp ipv4 unicast summary" "sb-sum"
    "UP" "rl" "show bgp ipv4 unicast neighbors" "sb-nei"
    "UP" "rl" "show bgp ipv4 unicast neighbors A.B.C.D" "sb-nei"
    "B" "rl" "neighbor A.B.C.D activate" "bg-on-peer"
    "B" "rl" "neighbor A.B.C.D timers <0-65535> <0-65535>" "bg-timer"
    "B" "rl" "no neighbor A.B.C.D timers" "bg-no-timer"
    "B" "rl" "neighbor A.B.C.D soft-reconfiguration inbound" "bg-soft"
    "B" "rl" "no neighbor A.B.C.D soft-reconfiguration inbound" "bg-no-soft"
    "B" "rl" "neighbor A.B.C.D route-reflector-client" "bg-client"
    "B" "rl" "no neighbor A.B.C.D route-reflector-client" "bg-no-client"
    "B" "rl" "neighbor A.B.C.D route-map WORD in" "bg-min"
    "B" "rl" "no neighbor A.B.C.D route-map WORD in" "bg-no-min"
    "B" "rl" "neighbor A.B.C.D route-map WORD out" "bg-mout"
    "B" "rl" "no neighbor A.B.C.D route-map WORD out" "bg-no-mout"
    "B" "rl" "neighbor A.B.C.D prefix-list WORD in" "bg-pin"
    "B" "rl" "no neighbor A.B.C.D prefix-list WORD in" "bg-no-pin"
    "B" "rl" "neighbor A.B.C.D prefix-list WORD out" "bg-pout"
    "B" "rl" "no neighbor A.B.C.D prefix-list WORD out" "bg-no-pout"
    "B" "rl" "timers bgp <0-65535> <0-65535>" "bg-timers"
    "B" "rl" "no timers bgp" "bg-no-timers"
    "C" "rl" "ip prefix-list WORD permit PREFIX" "ru-pl-p"
    "C" "rl" "ip prefix-list WORD permit PREFIX le <0-32>" "ru-pl-pl"
    "C" "rl" "ip prefix-list WORD permit PREFIX ge <0-32>" "ru-pl-pg"
    "C" "rl" "ip prefix-list WORD permit PREFIX ge <0-32> le <0-32>" "ru-pl-pgl"
    "C" "rl" "ip prefix-list WORD deny PREFIX" "ru-pl-d"
    "C" "rl" "ip prefix-list WORD deny PREFIX le <0-32>" "ru-pl-dl"
    "C" "rl" "ip prefix-list WORD deny PREFIX ge <0-32>" "ru-pl-dg"
    "C" "rl" "ip prefix-list WORD deny PREFIX ge <0-32> le <0-32>" "ru-pl-dgl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX" "ru-pl-ps"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX le <0-32>" "ru-pl-psl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX ge <0-32>" "ru-pl-psg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit PREFIX ge <0-32> le <0-32>" "ru-pl-psgl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX" "ru-pl-ds"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX le <0-32>" "ru-pl-dsl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX ge <0-32>" "ru-pl-dsg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny PREFIX ge <0-32> le <0-32>" "ru-pl-dsgl"
    "C" "rl" "no ip prefix-list WORD" "ru-no-pl"
    "C" "rl" "no ip prefix-list WORD seq <1-4294967295>" "ru-no-pl-s"
    "C" "rl" "route-map WORD" "ru-map"
    "C" "rl" "route-map WORD permit" "ru-map-p"
    "C" "rl" "route-map WORD deny" "ru-map-d"
    "C" "rl" "route-map WORD permit <0-65535>" "ru-map-p"
    "C" "rl" "route-map WORD deny <0-65535>" "ru-map-d"
    "C" "rl" "no route-map WORD" "ru-no-map"
    "C" "rl" "no route-map WORD permit <0-65535>" "ru-no-map-s"
    "C" "rl" "no route-map WORD deny <0-65535>" "ru-no-map-s"
    "M" "rl" "match ip address prefix-list WORD" "ru-prefix"
    "M" "rl" "no match ip address prefix-list" "ru-no-prefix"
    "M" "rl" "no match ip address prefix-list WORD" "ru-no-prefix"
    "M" "rl" "set local-preference <0-4294967295>" "ru-pref"
    "M" "rl" "no set local-preference" "ru-no-pref"
    "M" "rl" "no set local-preference <0-4294967295>" "ru-no-pref"
    "M" "rl" "set metric <0-4294967295>" "ru-med"
    "M" "rl" "no set metric" "ru-no-med"
    "M" "rl" "no set metric <0-4294967295>" "ru-no-med"
    "M" "rl" "set weight <0-65535>" "ru-weight"
    "M" "rl" "no set weight" "ru-no-weight"
    "M" "rl" "no set weight <0-65535>" "ru-no-weight"
    "M" "rl" "set as-path prepend LINE" "ru-path"
    "M" "rl" "no set as-path prepend" "ru-no-path"
    "M" "rl" "no set as-path prepend LINE" "ru-no-path"
    "M" "rl" "set ip next-hop A.B.C.D" "ru-hop"
    "M" "rl" "no set ip next-hop" "ru-no-hop"
    "M" "rl" "no set ip next-hop A.B.C.D" "ru-no-hop"
    "B" "rl" "neighbor A.B.C.D password plaintext LINE" "bg-key"
    "B" "rl" "no neighbor A.B.C.D password" "bg-no-key"
    "B" "rl" "aggregate-address PREFIX" "bg-sum-p"
    "B" "rl" "aggregate-address PREFIX summary-only" "bg-sum-p-only"
    "B" "rl" "no aggregate-address PREFIX" "bg-no-sum-p"
    "B" "rl" "no aggregate-address PREFIX summary-only" "bg-no-sum-p"
    "UP" "rl" "show ip prefix-list" "rs-prefix"
    "UP" "rl" "show ip prefix-list WORD" "rs-prefix"
    "UP" "rl" "show route-map" "rs-map"
    "UP" "rl" "show route-map WORD" "rs-map"
    "B" "rl" "no neighbor A.B.C.D activate" "bg-no-on"
    "B" "rl" "address-family ipv4 unicast" "bg-af"
    "B" "rl" "exit-address-family" "bg-af-end"
    "UP" "rl" "show ip route" "ar-route"
    "UP" "rl" "show ip ospf neighbors" "ar-ospf-nei"
    "UP" "rl" "show ip ospf interface brief" "sh-ospf-brief"
    "UP" "sl" "show spanning-tree" "ar-stp"
    "P" "" "copy running-config startup-config" "save"
    "P" "" "erase all zeroize" "erase"
    "P" "" "boot system" "reload"
    "P" "sl" "clear mac-address" "clear-mac"
    "P" "" "clear arp" "clear-arp"
    "C" "" "ip route PREFIX A.B.C.D" "route-via-p"
    "C" "" "ip route PREFIX A.B.C.D distance <1-255>" "route-via-p"
    "C" "" "ip route PREFIX IFACE" "route-out-p"
    "C" "" "ip route PREFIX IFACE distance <1-255>" "route-out-p"
    "C" "" "ip route PREFIX nullroute" "route-null-p"
    "C" "" "ip route PREFIX nullroute distance <1-255>" "route-null-p"
    "C" "" "no ip route PREFIX" "no-route-p"
    "C" "" "no ip route PREFIX A.B.C.D" "no-route-via-p"
    "C" "" "no ip route PREFIX A.B.C.D distance <1-255>" "no-route-via-p"
    "C" "" "no ip route PREFIX IFACE" "no-route-out-p"
    "C" "" "no ip route PREFIX nullroute" "no-route-null-p"
    "C" "sl" "spanning-tree" "p-stp-on"
    "C" "sl" "no spanning-tree" "p-stp-off"
    "C" "sl" "spanning-tree mode mstp" "p-stp-mode-mstp"
    "C" "sl" "spanning-tree mode rapid-pvst" "p-stp-mode-rstp"
    "C" "sl" "spanning-tree priority <0-15>" "p-stp-prio16"
    "C" "sl" "no spanning-tree priority" "p-stp-no-prio"
    "R" "rl" "area <0-4294967295>" "nothing"
    "R" "rl" "area A.B.C.D" "nothing"
    "I" "" "ip address PREFIX" "addr-p"
    "I" "" "ip address PREFIX secondary" "addr2-p"
    "I" "" "no ip address PREFIX" "no-addr-p"
    "I" "" "no ip address PREFIX secondary" "no-addr2-p"
    "I" "r" "encapsulation dot1q <1-4094>" "dot1q"
    "I" "r" "no encapsulation dot1q <1-4094>" "no-dot1q"
    "I" "r" "routing" "nothing"
    "I" "l" "routing" "sw-off"
    "I" "sl" "no routing" "sw-on"
    "I" "sl" "vlan access <1-4094>" "sw-vlan"
    "I" "sl" "no vlan access" "no-sw-vlan"
    "I" "sl" "no vlan access <1-4094>" "no-sw-vlan"
    "I" "sl" "vlan trunk native <1-4094>" "ar-native"
    "I" "sl" "no vlan trunk native" "no-sw-native"
    "I" "sl" "vlan trunk allowed all" "ar-allow-all"
    "I" "sl" "vlan trunk allowed VLANS" "ar-allow"
    "I" "sl" "no vlan trunk allowed" "ar-allow-all"
    "I" "sl" "no vlan trunk allowed VLANS" "allow-rem"
    "I" "sl" "spanning-tree port-type admin-edge" "p-edge"
    "I" "sl" "no spanning-tree port-type" "p-no-edge"
    "I" "sl" "no spanning-tree port-type admin-edge" "p-no-edge"
    "I" "sl" "spanning-tree port-priority <0-15>" "p-port-prio16"
    "I" "sl" "no spanning-tree port-priority" "p-no-port-prio"
    "I" "sl" "spanning-tree cost <1-200000000>" "p-stp-cost"
    "I" "sl" "no spanning-tree cost" "p-no-stp-cost"
    "I" "" "lag <1-128>" "lg-into"
    "I" "" "no lag" "lg-no"
    "I" "" "no lag <1-128>" "lg-no"
    "I" "" "lacp mode active" "lg-lacp"
    "I" "" "lacp mode passive" "lg-lacp"
    "I" "" "no lacp mode" "lg-static"
    "I" "" "no lacp mode active" "lg-static"
    "I" "" "lacp rate fast" "nothing"
    "I" "" "lacp rate slow" "nothing"
    "UP" "" "show lacp interfaces" "ld-show"
    "UP" "" "show lacp aggregates" "ld-show"
    "I" "rl" "ip ospf passive" "p-if-quiet"
    "B" "rl" "network PREFIX" "bg-net-p"
    "B" "rl" "no network PREFIX" "bg-no-net-p"
    "B" "rl" "redistribute ospf" "bg-ospf"
    "B" "rl" "no redistribute ospf" "bg-no-ospf"
    "UP" "rl" "show vrrp" "sh-vrrp"
    "UP" "rl" "show vrrp brief" "sh-vrrp-brief"
    "C" "rl" "router vrrp enable" "nothing"
    "C" "rl" "no router vrrp enable" "nothing"
    "I" "rl" "vrrp <1-255> address-family ipv4" "vr-enter"
    "I" "rl" "no vrrp <1-255> address-family ipv4" "vr-no-group"
    "G" "" "address A.B.C.D primary" "vrg-ip"
    "G" "" "no address A.B.C.D primary" "vrg-no-ip"
    "G" "" "priority <1-254>" "vrg-prio"
    "G" "" "no priority" "vrg-no-prio"
    "G" "" "no priority <1-254>" "vrg-no-prio"
    "G" "" "preempt" "vrg-preempt"
    "G" "" "no preempt" "vrg-no-preempt"
    "G" "" "no shutdown" "nothing"
    "I" "rl" "no ip ospf passive" "p-if-no-quiet"
    "C" "rl" "interface IFACE mode gre ipv4" "tm-gre"
    "I" "rl" "source ip A.B.C.D" "tn-src"
    "I" "rl" "no source ip" "tn-no-src"
    "I" "rl" "no source ip A.B.C.D" "tn-no-src"
    "I" "rl" "destination ip A.B.C.D" "tn-dst"
    "I" "rl" "no destination ip" "tn-no-dst"
    "I" "rl" "no destination ip A.B.C.D" "tn-no-dst"
    "I" "rl" "ttl <1-255>" "nothing"
};
static NOT_ARUBA: &[&str] = &[
    "show logging", "logging buffered",
    "ipv6 unicast-routing", "ipv6 router", "ipv6 ospf ", "ipv6 nd ra", "show ipv6 ospf ", "ipv6 enable", "passive-interface IFACE",
    "show ip bgp", "show bgp", "clear ip bgp", "vrrp", "standby", "address-family ipv4", "exit-address-family", "neighbor WORD", "neighbor A.B.C.D peer-group", "neighbor A.B.C.D activate", "neighbor A.B.C.D password", "neighbor A.B.C.D timers", "neighbor A.B.C.D soft-reconfiguration", "neighbor A.B.C.D route-reflector-client", "neighbor A.B.C.D route-map", "neighbor A.B.C.D prefix-list", "neighbor A.B.C.D send-community", "bgp default", "timers bgp", "auto-summary", "synchronization", "aggregate-address", "ip prefix-list", "show ip prefix-list", "show route-map", "lldp run", "show lldp", "cdp ", "show vrrp", "show standby",
    "ip access-list", "access-list <1-199>", "ip access-group", "show access-lists", "show ip access-lists", "clear access-list",
    "show interfaces", "show ip arp", "show ip ospf neighbor", "show ip interface", "show mac", "show vlan", "show arp", "show cdp", "show ip route", "show spanning-tree", "show ip protocols", "reload", "clear mac", "terminal", "ip domain",
    "ip domain-lookup", "ip default-gateway", "ip route A.B.C.D", "ip routing", "spanning-tree", "encapsulation dot1Q", "switchport", "switchport mode", "ip address A.B.C.D", "network", "passive-interface IFACE", "redistribute static subnets", "redistribute connected subnets", "interface range", "copy running-config",
    "tunnel ", "crypto ", "show crypto", "encryption", "hash", "authentication", "group", "lifetime", "mode ", "set ",
    "channel-group", "show etherchannel", "ip inspect", "show ip inspect", "route-map", "match", "ip dhcp", "service dhcp", "ip nat", "show ip dhcp", "show ip nat", "clear ip nat", "clear ip dhcp", "network A.B.C.D MASK", "domain-name", "lease",
];

static NOT_ARISTA: &[&str] = &[
    "tunnel source IFACE", "tunnel mode", "tunnel protection", "crypto ", "show crypto", "encryption", "hash", "authentication", "group", "lifetime", "mode ", "set transform-set", "set pfs", "set security",
    "cdp ", "address-family ipv4 unicast", "match interface", "auto-summary", "synchronization",
    "bgp router-id", "network A.B.C.D mask", "redistribute ospf <1-65535>", "vrrp <1-255> ip", "vrrp <1-255> priority", "standby", "show standby",
    "banner motd LINE", "ip domain-lookup", "ip domain lookup", "ip default-gateway", "ip route A.B.C.D", "spanning-tree mode", "spanning-tree extend", "spanning-tree vlan", "encapsulation dot1Q",
    "switchport mode dynamic", "switchport mode", "switchport nonegotiate", "switchport trunk encapsulation", "ip ospf <1-65535>", "show cdp", "redistribute static subnets", "redistribute connected subnets",
    "show etherchannel", "ip inspect", "show ip inspect", "ip dhcp", "service dhcp", "ip nat inside", "ip nat outside", "show ip dhcp", "show ip nat translations", "clear ip nat", "clear ip dhcp", "default-router", "dns-server", "network A.B.C.D MASK", "domain-name", "lease",
];

/// The table of a vendor: the common one without `not`, and what is its own.
pub(crate) fn table_of(common: &'static [Cmd], own: &'static [Cmd], not: &[&str], no: &str, kind: Kind, mode: char) -> Vec<&'static Cmd> {
    let k = match kind {
        Kind::Router => 'r',
        Kind::Switch => 's',
        _ => 'l',
    };
    let left_out = |c: &Cmd| {
        let bare = c.pat.strip_prefix(no).unwrap_or(c.pat);
        // "switchport mode" alone means only the command that ends there.
        not.iter().any(|n| bare == *n || bare.starts_with(n) && *n != "switchport mode")
    };
    common.iter().filter(|c| !left_out(c)).chain(own).filter(|c| c.modes.contains(mode) && (c.only.is_empty() || c.only.contains(k))).collect()
}

pub fn available(kind: Kind, mode: char, vendor: Vendor) -> Vec<&'static Cmd> {
    if vendor == Vendor::Aruba {
        return crate::igp::more(table_of(CMDS, ARUBA, NOT_ARUBA, "no ", kind, mode), kind, mode, vendor);
    }
    if vendor == Vendor::Arista {
        return crate::igp::more(table_of(CMDS, ARISTA, NOT_ARISTA, "no ", kind, mode), kind, mode, vendor);
    }
    let k = match kind {
        Kind::Router => 'r',
        Kind::Switch => 's',
        _ => 'l',
    };
    let table = if vendor.is_kin() { crate::kin::table(vendor) } else { CMDS };
    crate::igp::more(table.iter().filter(|c| c.modes.contains(mode) && (c.only.is_empty() || c.only.contains(k))).collect(), kind, mode, vendor)
}

/// `show ... | include text`
pub(crate) fn split_pipe(line: &str) -> (&str, Option<&str>) {
    let first = line.split_whitespace().next().unwrap_or("").to_lowercase();
    let show = first.len() >= 2 && ("show".starts_with(&first) || "do".starts_with(&first));
    match line.find('|') {
        Some(i) if show => (line[..i].trim_end(), Some(line[i + 1..].trim())),
        _ => (line, None),
    }
}

pub(crate) fn filter(text: &str, how: &str) -> Result<String, ()> {
    let (word, pat) = how.split_once(' ').ok_or(())?;
    let (word, pat) = (word.to_lowercase(), pat.trim());
    if pat.is_empty() || word.is_empty() {
        return Err(());
    }
    // `a|b` means either, `^a` the start of a line.
    let hit = |l: &str| pat.split('|').any(|p| p.strip_prefix('^').map_or(l.contains(p), |p| l.starts_with(p)));
    let lines = text.lines();
    let keep: Vec<&str> = if "include".starts_with(&word) {
        lines.filter(|l| hit(l)).collect()
    } else if "exclude".starts_with(&word) {
        lines.filter(|l| !hit(l)).collect()
    } else if "begin".starts_with(&word) {
        lines.skip_while(|l| !hit(l)).collect()
    } else if "section".starts_with(&word) {
        let mut on = false;
        lines
            .filter(|l| {
                if !l.starts_with(' ') {
                    on = hit(l);
                }
                on
            })
            .collect()
    } else {
        return Err(());
    };
    Ok(keep.join("\n"))
}

impl Lab {
    pub fn ios_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        if let Some((end, mut text)) = s.banner.take() {
            if end == '\u{4}' {
                // Arista: the text ends with a line that says EOF.
                if line.trim() == "EOF" {
                    self.devices[d].banner = text.trim_end_matches('\n').into();
                } else {
                    s.banner = Some((end, format!("{text}{line}\n")));
                }
                return ok("");
            }
            let line = if end == '\u{3}' { line.replace("^C", "\u{3}") } else { line.to_string() };
            match line.split_once(end) {
                Some((last, _)) => {
                    text.push_str(last);
                    self.devices[d].banner = text.trim_end_matches('\n').into();
                }
                None => {
                    text.push_str(&line);
                    text.push('\n');
                    s.banner = Some((end, text));
                }
            }
            return ok("");
        }
        // Who logs in to an Aruba switch as its manager may do everything at once.
        let aruba = self.devices[d].vendor.direct();
        if aruba && s.at == At::User {
            s.at = At::Priv;
        }
        let body = line.trim_end();
        let bare = body.trim_start();
        if bare.is_empty() || bare.starts_with('!') {
            return ok("");
        }
        if !matches!(s.at, At::User | At::Priv) || s.history.last().map(String::as_str) != Some(bare) {
            s.history.push(bare.into());
            if s.history.len() > 200 {
                s.history.remove(0);
            }
        }
        let (cmd, pipe) = split_pipe(body);
        let mut r = self.run_line(d, s, cmd);
        if aruba && r.error == Some("invalid") && s.at != At::Priv && bare.starts_with("sh") {
            // Show commands work everywhere.
            let r = self.ios_exec(d, &mut Session { at: At::Priv, history: s.history.clone(), ..Default::default() }, line);
            return r;
        }
        if let (Some(how), None) = (pipe, r.error) {
            match filter(&r.out, how) {
                Ok(t) => r.out = t,
                Err(()) => return self.invalid(d, s, body.find('|').unwrap_or(0) + 1),
            }
        }
        r
    }

    fn invalid(&self, d: usize, s: &Session, at: usize) -> Reply {
        if self.devices[d].vendor == Vendor::Aruba {
            let line = s.history.last().map(String::as_str).unwrap_or("");
            return err("invalid", format!("Invalid input: {}", line.get(at..).and_then(|l| l.split_whitespace().next()).unwrap_or(line)));
        }
        let pad = " ".repeat(prompt(&self.devices[d], s).chars().count() + at);
        err("invalid", format!("{pad}^\n% Invalid input detected at '^' marker."))
    }

    fn run_line(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        let dev = self.devices[d].clone();
        let find = |mode: char| {
            Table { cmds: available(dev.kind, mode, dev.vendor), iface: &|x: &str| dev.iface_name(x), types: dev.iface_types() }.find(line)
        };
        let mode = letter(&s.at);
        let mut m = find(mode);
        if !matches!(m, Match::Ok(..)) && matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Gate(..) | At::Vpn(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..) | At::Kin(..) | At::Igp(..)) {
            // Global commands work inside a section and leave it.
            let global = find('C');
            if matches!(global, Match::Ok(..)) {
                s.at = At::Config;
                m = global;
            }
        }
        if let Match::Ok(id, args) = m {
            if let (At::Skip(_), false) = (&s.at, matches!(id, "do" | "up" | "end")) {
                s.at = At::Config;
            }
            return self.ios_run(d, s, id, &args);
        }
        if let Some(r) = self.keep(d, s, line) {
            return r;
        }
        let bare = line.trim_start().to_lowercase();
        let known = bare.strip_prefix("no ").unwrap_or(&bare).trim_start();
        if !matches!(s.at, At::User | At::Priv) && !bare.starts_with("no ") {
            // The word itself or at least three letters of it: "line con 0", "router ospf 1".
            let opens = |w: &str| {
                let typed: Vec<&str> = known.split_whitespace().collect();
                let want: Vec<&str> = w.split(' ').collect();
                typed.len() >= want.len() && want.iter().zip(&typed).all(|(w, t)| w == t || (t.len() >= 3 && w.starts_with(t)))
            };
            if let Some((_, p)) = SECTIONS.iter().find(|(w, _)| opens(w)) {
                s.at = At::Skip(p);
                return err("unsupported", NOT_YET);
            }
        }
        if let At::Skip(_) = s.at {
            return err("unsupported", NOT_YET);
        }
        let mut words = known.split_whitespace();
        let (first, second) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        match m {
            Match::Incomplete => return err("incomplete", "% Incomplete command."),
            Match::Ambiguous => return err("ambiguous", format!("% Ambiguous command:  \"{}\"", line.trim())),
            _ => {}
        }
        let later = LATER.iter().any(|(ms, w)| ms.contains(mode) && starts(w, first))
            || matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Gate(..) | At::Vpn(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..) | At::Kin(..) | At::Igp(..)) && LATER.iter().any(|(ms, w)| *ms == "C" && starts(w, first));
        if mode == 'B' && first.len() >= 3 && "neighbor".starts_with(first) && known.split_whitespace().nth(2).is_some_and(|w| w.len() >= 3 && starts(PEER_LATER, w)) {
            return err("unsupported", NOT_YET);
        }
        let show = first.len() >= 2 && "show".starts_with(first);
        // Only when the words are right for a real device but unknown here.
        let ours = Table { cmds: available(dev.kind, mode, dev.vendor), iface: &|x: &str| dev.iface_name(x), types: dev.iface_types() };
        let depth_ok = |words: usize| {
            let head: Vec<&str> = known.split_whitespace().take(words).collect();
            !matches!(ours.find(&head.join(" ")), Match::Invalid(_))
        };
        if show {
            if starts(SHOW_LATER, second) && !(depth_ok(3) && known.split_whitespace().count() > 3) {
                return err("unsupported", NOT_YET);
            }
        } else if later {
            // "ip address 300.1.1.1" is a mistake, "ip nat inside" is not simulated.
            let two_known = !second.is_empty() && depth_ok(2) && ours.cmds.iter().any(|c| c.pat.trim_start_matches("no ").starts_with(&first[..first.len().min(2)]));
            if !two_known && dev.kind == Kind::Switch && first.len() >= 4 && "router".starts_with(first) {
                return err("rejected", "% netzy: this is a layer 2 switch, it does not route. A router or a layer 3 switch does.");
            }
            if !two_known {
                return err("unsupported", NOT_YET);
            }
        }
        let Match::Invalid(at) = m else { return ok("") };
        if dev.vendor != Vendor::Aruba && matches!(s.at, At::User | At::Priv) && at == line.len() - line.trim_start().len() && second.is_empty() {
            return err("invalid", "% Unknown command or computer name, or unable to find computer address");
        }
        self.invalid(d, s, at)
    }

    /// `?`: one line per possibility, or the matching words when the last word is unfinished.
    pub fn ios_help(&self, d: usize, s: &Session, line: &str) -> String {
        let dev = &self.devices[d];
        if dev.vendor.direct() && s.at == At::User {
            return self.ios_help(d, &Session { at: At::Priv, ..Default::default() }, line);
        }
        let table = Table { cmds: available(dev.kind, letter(&s.at), dev.vendor), iface: &|x: &str| dev.iface_name(x), types: dev.iface_types() };
        let doing = matches!(s.at, At::Config | At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Gate(..) | At::Vpn(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..) | At::Kin(..) | At::Igp(..)).then(|| line.trim_start().strip_prefix("do ")).flatten();
        if let Some(rest) = doing {
            return self.ios_help(d, &Session { at: At::Priv, ..Default::default() }, rest);
        }
        match table.next(line) {
            Ok(w) if w.is_empty() => "% Unrecognized command".into(),
            Ok(w) if !line.is_empty() && !line.ends_with(' ') => w.join("  "),
            Ok(w) => {
                let wide = w.iter().map(|x| x.len()).max().unwrap_or(0).max(10);
                w.iter().map(|x| format!("  {x:wide$}  {}", show::help_text(line, x)).trim_end().to_string()).collect::<Vec<_>>().join("\n")
            }
            Err(Match::Ambiguous) => format!("% Ambiguous command:  \"{}\"", line.trim()),
            Err(_) => "% Unrecognized command".into(),
        }
    }

    pub fn ios_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        let dev = &self.devices[d];
        if dev.vendor.direct() && s.at == At::User {
            return self.ios_complete(d, &Session { at: At::Priv, ..Default::default() }, line);
        }
        let try_mode = |m| Table { cmds: available(dev.kind, m, dev.vendor), iface: &|x: &str| dev.iface_name(x), types: dev.iface_types() }.complete(line);
        if let (Some(rest), false) = (line.strip_prefix("do "), matches!(s.at, At::User | At::Priv)) {
            return self.ios_complete(d, &Session { at: At::Priv, ..Default::default() }, rest).map(|x| format!("do {x}"));
        }
        try_mode(letter(&s.at)).or_else(|| matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Gate(..) | At::Vpn(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..) | At::Kin(..) | At::Igp(..)).then(|| try_mode('C')).flatten())
    }

    pub(crate) fn ios_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        // Arista writes 10.0.0.1/24: from here on it is address and mask, or wildcard bits for OSPF.
        if let (Some(plain), Some((net, len))) = (id.strip_suffix("-p"), a.first().and_then(|x| x.split_once('/'))) {
            let mask = Net::new(Ip::UNSPECIFIED, len.parse().unwrap_or(32)).mask();
            let second = if plain.starts_with("p-") && plain.ends_with("net") { Ip::from(!u32::from(mask)) } else { mask };
            let mut b = vec![net.to_string(), second.to_string()];
            b.extend_from_slice(&a[1..]);
            return self.ios_run(d, s, plain, &b);
        }
        let ip = |i: usize| a[i].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
        let num = |i: usize| a[i].parse::<u16>().unwrap_or(0);
        if let Some(r) = self.kin_inside(d, s, id, a) {
            return r;
        }
        match id {
            _ if id.starts_with("kn-") => return self.kin_run(d, s, id, a),
            _ if id.starts_with("kd-") || id.starts_with("kz-") || id.starts_with("kr-") => return self.kin_show(d, id, a),
            "enable" => s.at = At::Priv,
            "disable" => s.at = At::User,
            "leave" => {
                s.at = At::User;
                return Reply { closed: true, ..Default::default() };
            }
            "conf" => {
                s.at = At::Config;
                if self.devices[d].vendor == Vendor::Aruba {
                    return ok("");
                }
                return ok("Enter configuration commands, one per line.  End with CNTL/Z.");
            }
            "end" => s.at = At::Priv,
            "up" => {
                s.at = match &s.at {
                    At::Config => At::Priv,
                    At::Kin('n', n) => At::Kin('N', n.clone()),
                    At::Kin('N', n) => At::Bgp(n[0].parse().unwrap_or(0)),
                    At::Kin('5', _) => At::Config,
                    At::Kin(c, n) if !n.is_empty() => At::Kin(match c { '2' => '1', '4' => '3', c => c.to_ascii_uppercase() }, vec![]),
                    At::Vlan(_) if self.devices[d].vendor == Vendor::Zte => At::Kin('S', vec![]),
                    At::Bgp(n) if !s.path.is_empty() => {
                        s.path.clear();
                        At::Bgp(*n)
                    }
                    At::Gate(l, _) => At::If(l.clone()),
                    // Policies and profiles lie inside of "ip security" at Arista.
                    At::Vpn('K' | 'T' | 'Y', _) if self.devices[d].vendor == Vendor::Arista => At::Vpn('O', String::new()),
                    // A pool lies inside its server at Arista and Aruba.
                    At::Pool(n) if !n.is_empty() && !self.devices[d].vendor.sides() => At::Pool(String::new()),
                    _ => At::Config,
                }
            }
            "do" => {
                let mut inner = Session { at: At::Priv, history: s.history.clone(), ..Default::default() };
                let mut r = self.run_line(d, &mut inner, &a[0]);
                r.closed = false;
                if inner.at == At::Config {
                    return err("rejected", "% Already in configuration mode.");
                }
                return r;
            }
            "nothing" => {}
            "later" => return err("unsupported", NOT_YET),
            "ping" => return self.ios_ping(d, a),
            "trace" => return self.ios_trace(d, &a[0]),
            "save" => {
                self.devices[d].startup = Some(crate::dialect::config(&self.devices[d], true));
                return ok("Building configuration...\n[OK]");
            }
            "erase" => {
                self.devices[d].startup = None;
                return ok("[OK]\nErase of nvram: complete");
            }
            "reload" => {
                self.reload(d);
                *s = Session::default();
                return ok("%SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload Command.");
            }
            "clear-arp" => self.devices[d].arp.clear(),
            "clear-mac" => self.devices[d].macs.clear(),
            "clear-count" => self.devices[d].ifaces.iter_mut().for_each(|f| f.count = Counters::default()),
            "sh-hist" => return ok(s.history.iter().rev().take(20).rev().map(|h| format!("  {h}")).collect::<Vec<_>>().join("\n")),
            "sh-run" => return ok(show::running(&self.devices[d])),
            "sh-run-if" => {
                let Some(i) = self.devices[d].iface(&a[0]) else { return rejected("% Interface does not exist") };
                let mut t = vec!["Building configuration...\n".to_string(), "Current configuration:".into(), "!".into()];
                let own = show::iface_config(&self.devices[d], i);
                t.extend(if self.devices[d].vendor.is_kin() { crate::kin::out(&self.devices[d], own) } else { own });
                t.push("end".into());
                return ok(t.join("\n"));
            }
            "sh-start" => {
                return match &self.devices[d].startup {
                    Some(t) => ok(t.join("\n")),
                    None => rejected("startup-config is not present"),
                }
            }
            _ if id.starts_with("ar-") && !matches!(id, "ar-native" | "ar-allow" | "ar-allow-all") => return self.aruba_show(d, id, a),
            _ if id.starts_with("sv-") => return self.service_run(d, s, id, a),
            _ if id.starts_with("fw-") => return self.guard_run(d, s, id, a),
            _ if id.starts_with("acl-") => return self.acl_run(d, s, id, a),
            _ if id.starts_with("fe-") => return self.fence_run(d, s, id, a),
            _ if id.starts_with("lg-") => return self.lag_run(d, s, id, a),
            _ if id.starts_with("ld-") => return self.lag_show(d, id),
            _ if id.starts_with("dr-") => return self.door_run(d, s, id, a),
            _ if id.starts_with("ig-") => return self.igp_run(d, s, id, a),
            _ if id.starts_with("gs-") => return self.igp_show(d, id),
            _ if id.starts_with("bg-") => return self.bgp_run(d, s, id, a),
            _ if id.starts_with("sb-") => return self.bgp_show(d, id, a),
            _ if id.starts_with("ru-") => return self.rules_run(d, s, id, a),
            _ if id.starts_with("rs-") => return self.rules_show(d, id, a),
            _ if id.starts_with("ll-") => return self.meet_run(d, s, id),
            _ if id.starts_with("ls-") || id.starts_with("lc-") => return self.meet_show(d, id, a),
            "s6-ping" => return self.ping_six(d, a[0].parse().unwrap(), a.get(1).and_then(|n| n.parse().ok()).unwrap_or(5), 100),
            "s6-trace" => return self.trace_six(d, a[0].parse().unwrap()),
            "s6-clear" => self.devices[d].near6.clear(),
            _ if id.starts_with("s6-") => return self.six_show(d, id, a),
            _ if id.starts_with("v6") => return self.six_run(d, s, id, a),
            _ if id.starts_with("vs-") => return self.vpn_show(d, id),
            _ if ["tn-", "tm-", "vp-", "vk-", "vt-", "vy-"].iter().any(|x| id.starts_with(x)) => return self.vpn_run(d, s, id, a),
            _ if id.starts_with("vr-") || id.starts_with("vrg-") => return self.gate_run(d, s, id, a),
            _ if id.starts_with("sh-vrrp") || id.starts_with("sh-standby") => return self.gate_show(d, id),
            _ if id.starts_with("p-") => return self.proto_run(d, s, id, a),
            _ if id.starts_with("sh-stp") || id.starts_with("sh-ospf") || id == "sh-protocols" => return self.ios_proto_show(d, id, a),
            _ if id.starts_with("sh-") => return self.ios_show(d, id, a),

            // ---- global configuration ----
            "host" => {
                let n = &a[0];
                let good = n.starts_with(|c: char| c.is_ascii_alphabetic()) && n.len() <= 63 && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
                if !good {
                    return rejected("% Hostname contains one or more illegal characters.");
                }
                self.devices[d].hostname = n.clone();
            }
            "no-host" => self.devices[d].hostname = if self.devices[d].kind == Kind::Router { "Router".into() } else { "Switch".into() },
            "int" => {
                if a[0] == self.devices[d].vendor.null() {
                    return rejected(format!("% netzy has no settings for {}", a[0]));
                }
                self.devices[d].ensure_iface(&a[0]);
                if let (Some(PortKind::Svi(v)), Vendor::Dell) = (self.devices[d].iface(&a[0]).map(|i| self.devices[d].ifaces[i].kind), self.devices[d].vendor) {
                    // The interface is the VLAN.
                    self.devices[d].vlans.entry(v).or_insert(vlan_name(v));
                }
                s.at = At::If(vec![a[0].clone()]);
            }
            "int-range" => match self.devices[d].iface_range(&a[0]) {
                Some(v) => s.at = At::If(v),
                None => return rejected("% Invalid interface range"),
            },
            "no-int" => {
                let dev = &mut self.devices[d];
                match dev.iface(&a[0]) {
                    None => return rejected("% Interface does not exist"),
                    Some(i) if dev.ifaces[i].kind == PortKind::Physical || dev.ifaces[i].kind == PortKind::Svi(1) => {
                        return rejected("% Removal of physical interfaces is not permitted")
                    }
                    Some(i) => {
                        if let (PortKind::Svi(v), Vendor::Dell) = (dev.ifaces[i].kind, dev.vendor) {
                            dev.vlans.remove(&v);
                            dev.macs.retain(|k, _| k.0 != v);
                        }
                        dev.drop_iface(i)
                    }
                }
            }
            "def-int" => {
                let dev = &mut self.devices[d];
                let Some(i) = dev.iface(&a[0]) else { return rejected("% Interface does not exist") };
                let mut f = dev.blank(a[0].clone(), dev.ifaces[i].kind);
                f.mac = dev.ifaces[i].mac;
                f.peer = dev.ifaces[i].peer;
                if f.kind == PortKind::Physical {
                    dev.port_default(&mut f);
                }
                dev.ifaces[i] = f;
                return ok(format!("Interface {} set to default configuration", a[0]));
            }
            "banner" => {
                let mut c = a[0].chars();
                let mut end = c.next().unwrap_or('#');
                let mut rest = c.as_str();
                if end == '^' && rest.starts_with('C') {
                    end = '\u{3}'; // a saved configuration writes Ctrl-C as the two characters ^C
                    rest = &rest[1..];
                }
                let rest = rest.replace("^C", "\u{3}");
                match rest.split_once(end) {
                    Some((t, _)) => self.devices[d].banner = t.into(),
                    None => {
                        s.banner = Some((end, if rest.is_empty() { String::new() } else { format!("{rest}\n") }));
                        return ok(format!("Enter TEXT message.  End with the character '{}'.", if end == '\u{3}' { "^C".into() } else { end.to_string() }));
                    }
                }
            }
            "banner-eof" => {
                s.banner = Some(('\u{4}', String::new()));
                return ok("Enter TEXT message. Type 'EOF' on its own line to end.");
            }
            "no-banner" => self.devices[d].banner.clear(),
            "dns" => self.devices[d].domain_lookup = true,
            "no-dns" => self.devices[d].domain_lookup = false,
            "vlan" => {
                let v: Vec<u16> = Vlans::parse(&a[0]).map(|v| v.iter().collect()).unwrap_or_default();
                if v.iter().any(|v| (1002..=1005).contains(v)) {
                    return rejected("% VLANs 1002 to 1005 are reserved");
                }
                for n in &v {
                    self.devices[d].vlans.entry(*n).or_insert(format!("VLAN{n:04}"));
                }
                s.at = At::Vlan(v);
            }
            "no-vlan" => {
                for v in Vlans::parse(&a[0]).iter().flat_map(|v| v.iter().collect::<Vec<_>>()) {
                    if v == 1 {
                        return rejected("%Default VLAN 1 may not be deleted.");
                    }
                    self.devices[d].vlans.remove(&v);
                    self.devices[d].macs.retain(|k, _| k.0 != v);
                }
            }
            "routing" => self.devices[d].ip_routing = true,
            "no-routing" => {
                self.devices[d].ip_routing = false;
                self.devices[d].drop_ospf();
            }
            "gw" => self.devices[d].gateway = Some(ip(0)),
            "no-gw" => self.devices[d].gateway = None,
            _ if id.starts_with("route-") => return self.add_route(d, id, a),
            _ if id.starts_with("no-route") => {
                let len = len_of(ip(1));
                let n = self.devices[d].routes.len();
                self.devices[d].routes.retain(|r| {
                    let same = Some(r.net.len) == len && r.net.ip == ip(0);
                    !(same
                        && match id {
                            "no-route" => true,
                            "no-route-via" => r.via == Some(ip(2)),
                            "no-route-null" => r.out.as_deref() == Some("nullroute"),
                            _ => r.out.as_deref() == Some(&a[2]),
                        })
                });
                if n == self.devices[d].routes.len() {
                    return rejected("%No matching route to delete");
                }
            }
            "vname" | "no-vname" => {
                let At::Vlan(v) = s.at.clone() else { return ok("") };
                if v.contains(&1) {
                    return rejected("%Default VLAN 1 may not have its name changed.");
                }
                if id == "vname" && (v.len() > 1 || self.devices[d].vlans.iter().any(|(n, x)| *x == a[0] && *n != v[0])) {
                    return rejected("% A VLAN name must be used only once.");
                }
                for n in v {
                    self.devices[d].vlans.insert(n, if id == "vname" { a[0].clone() } else { format!("VLAN{n:04}") });
                }
            }
            _ => {
                // ---- interface configuration ----
                let At::If(names) = s.at.clone() else { return ok("") };
                let mut out = Reply::default();
                for n in names {
                    if let Some(i) = self.devices[d].iface(&n) {
                        let r = self.iface_set(d, i, id, a, num);
                        out.error = out.error.or(r.error);
                        if !r.out.is_empty() && !out.out.contains(&r.out) {
                            out.out += &format!("{}{}", if out.out.is_empty() { "" } else { "\n" }, r.out);
                        }
                    }
                }
                return out;
            }
        }
        ok("")
    }

    fn add_route(&mut self, d: usize, id: &str, a: &[String]) -> Reply {
        let ip = |i: usize| a[i].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
        let (to, mask) = (ip(0), ip(1));
        let Some(len) = len_of(mask) else { return rejected("%Inconsistent address and mask") };
        let net = Net::new(to, len);
        if net.network() != to {
            return rejected("%Inconsistent address and mask");
        }
        let (via, out, more) = match id {
            "route-out" => (None, Some(a[2].clone()), a.get(3)),
            "route-null" => (None, Some("nullroute".into()), a.get(2)),
            "route-both" => (Some(ip(3)), Some(a[2].clone()), a.get(4)),
            _ => (Some(ip(2)), None, a.get(3)),
        };
        if let Some(v) = via {
            if !usable(v) || self.devices[d].ifaces.iter().any(|f| f.ips.iter().any(|n| n.ip == v)) {
                return rejected("%Invalid next hop address (it's this router)");
            }
        }
        let named = id == "route-via-name";
        let distance = if named && a.len() < 5 { 1 } else { more.and_then(|m| m.parse().ok()).unwrap_or(1) };
        let name = if named { a.last().cloned().unwrap_or_default() } else { String::new() };
        let r = Static { net, via, out, distance, name };
        let dev = &mut self.devices[d];
        dev.routes.retain(|o| !(o.net == r.net && o.via == r.via && o.out == r.out));
        dev.routes.push(r);
        ok("")
    }

    fn iface_set(&mut self, d: usize, i: usize, id: &str, a: &[String], num: impl Fn(usize) -> u16) -> Reply {
        let ip = |i: usize| a[i].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
        let port = self.devices[d].is_switchport(i);
        let physical = self.devices[d].ifaces[i].kind == PortKind::Physical;
        if (id.starts_with("sw-") || id.starts_with("no-sw") || id.starts_with("allow") || id.starts_with("ar-")) && !(port || matches!(id, "sw-on" | "sw-off") && (physical || matches!(self.devices[d].ifaces[i].kind, PortKind::Lag(_)))) {
            return rejected(if physical { "Command rejected: this is a routed port." } else { "% Invalid command for this interface" });
        }
        let kind = self.devices[d].kind;
        let mut note = String::new();
        if id.starts_with("addr") {
            if port {
                return rejected(match kind {
                    Kind::L3Switch => "% IP addresses may not be configured on L2 links.",
                    _ => "% This is a layer 2 port. Give the address to an interface vlan.",
                });
            }
            if self.devices[d].ifaces[i].kind != PortKind::Loopback && matches!(self.devices[d].ifaces[i].kind, PortKind::Sub { .. }) && self.devices[d].ifaces[i].tag.is_none() {
                return rejected("% Configuring IP routing on a LAN subinterface is only allowed if that\nsubinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\nor ISL vLAN.");
            }
            let Some(len) = len_of(ip(1)).filter(|l| *l > 0) else {
                return rejected(format!("Bad mask 0x{:X} for address {}", u32::from(ip(1)), a[0]));
            };
            let n = Net::new(ip(0), len);
            if !usable(n.ip) {
                return rejected(format!("Not a valid host address - {}", n.ip));
            }
            if !n.is_host() {
                return rejected(format!("Bad mask /{len} for address {}", n.ip));
            }
            let dev = &self.devices[d];
            for (o, f) in dev.ifaces.iter().enumerate() {
                for (k, x) in f.ips.iter().enumerate() {
                    let replaced = o == i && k == 0 && id == "addr";
                    if !replaced && x.overlaps(n) && !(o == i && x.network() == n.network() && x.len == n.len && x.ip != n.ip) {
                        return rejected(format!("% {} overlaps with {}", n.network(), f.name));
                    }
                }
            }
            let ips = &mut self.devices[d].ifaces[i].ips;
            if id == "addr" {
                if ips.is_empty() { ips.push(n) } else { ips[0] = n }
            } else if ips.is_empty() {
                return rejected("% Primary address must be configured first");
            } else {
                ips.push(n);
            }
            self.devices[d].arp.retain(|_, l| l.iface != i);
            return ok("");
        }
        let vlans = || Vlans::parse(&a[0]).unwrap_or(Vlans::none());
        let dev = &mut self.devices[d];
        let used: Option<String> = dev.ifaces.iter().enumerate().find_map(|(o, f)| {
            let same = matches!((f.kind, dev.ifaces[i].kind), (PortKind::Sub { parent: x }, PortKind::Sub { parent: y }) if x == y);
            (id.starts_with("dot1q") && o != i && same && f.tag.is_some_and(|t| t.0 == num(0))).then(|| f.name.clone())
        });
        let f = &mut dev.ifaces[i];
        match id {
            "desc" => f.desc = a[0].clone(),
            "no-desc" => f.desc.clear(),
            "shut" => f.shutdown = true,
            "no-shut" => f.shutdown = false,
            "no-addr" => {
                if a.is_empty() {
                    f.ips.clear();
                    if dev.vendor == Vendor::Aruba {
                        (f.access, f.native, f.allowed) = (1, 1, Vlans::all());
                    }
                } else if f.ips.first().map(|n| n.ip) != Some(ip(0)) {
                    return rejected("% Invalid address");
                } else if f.ips.len() > 1 {
                    return rejected("% Must delete secondary before deleting primary");
                } else {
                    f.ips.clear();
                }
                dev.arp.retain(|_, l| l.iface != i);
            }
            "no-addr2" => {
                let n = f.ips.len();
                let mut k = 0;
                f.ips.retain(|x| {
                    k += 1;
                    k == 1 || x.ip != ip(0)
                });
                if n == f.ips.len() {
                    return rejected("% Invalid address");
                }
            }
            "speed" if !matches!(num(0), 10 | 100 | 1000) => return rejected("% The speed is 10, 100, 1000 or auto"),
            "speed" => f.speed = a[0].clone(),
            "speed-auto" => f.speed = "auto".into(),
            "dup-auto" | "dup-full" | "dup-half" => f.duplex = id[4..].into(),
            "dot1q" | "dot1q-native" => {
                if physical {
                    return rejected("% 802.1Q belongs on a subinterface, for example interface g0/0.10");
                }
                if let Some(o) = used {
                    return rejected(format!("%Configuration of multiple subinterfaces of the same main\ninterface with the same VID ({}) is not permitted.\nThis VID is already configured on {o}.", a[0]));
                }
                f.tag = Some((num(0), id == "dot1q-native"));
            }
            "no-dot1q" => {
                f.tag = None;
                f.ips.clear();
            }
            "sw-on" => {
                if f.mode == Mode::Routed {
                    f.mode = if dev.vendor != Vendor::Cisco { Mode::Access } else { Mode::Auto };
                    f.ips.clear();
                }
            }
            "sw-off" => {
                f.mode = Mode::Routed;
                if matches!(dev.vendor, Vendor::Dell | Vendor::Zte) {
                    // Nothing in their texts would show what stayed behind.
                    (f.access, f.native, f.allowed) = (1, 1, Vlans::all());
                }
                dev.macs.retain(|_, m| m.iface != i);
            }
            "sw-encap" => {}
            "sw-access" => f.mode = Mode::Access,
            "sw-trunk" => f.mode = Mode::Trunk,
            "sw-auto" | "sw-desirable" if !f.negotiate => {
                return rejected("Command rejected: Conflict between 'nonegotiate' and 'dynamic' status.")
            }
            "sw-auto" => f.mode = if dev.vendor.is_kin() { Mode::Access } else { Mode::Auto },
            "sw-desirable" => f.mode = Mode::Desirable,
            "sw-noneg" if matches!(f.mode, Mode::Auto | Mode::Desirable) => {
                return rejected("Command rejected: Conflict between 'nonegotiate' and 'dynamic' status.")
            }
            "sw-noneg" => f.negotiate = false,
            "sw-neg" => f.negotiate = true,
            "sw-vlan" => {
                f.access = num(0);
                if dev.vendor == Vendor::Aruba {
                    (f.mode, f.native, f.allowed) = (Mode::Access, 1, Vlans::all());
                }
                if let std::collections::btree_map::Entry::Vacant(e) = dev.vlans.entry(num(0)) {
                    e.insert(format!("VLAN{:04}", num(0)));
                    note = format!("% Access VLAN does not exist. Creating vlan {}", num(0));
                }
            }
            "no-sw-vlan" => f.access = 1,
            "sw-native" => f.native = num(0),
            "no-sw-native" => f.native = 1,
            "ar-native" => (f.mode, f.native) = (Mode::Trunk, num(0)),
            "ar-allow" => {
                // The first list replaces "all", the next ones add to it.
                if f.mode != Mode::Trunk || f.allowed == Vlans::all() {
                    f.allowed = Vlans::none();
                }
                f.mode = Mode::Trunk;
                vlans().iter().for_each(|v| f.allowed.set(v, true));
            }
            "ar-allow-all" => (f.mode, f.allowed) = (Mode::Trunk, Vlans::all()),
            "allow" => f.allowed = vlans(),
            "allow-add" => vlans().iter().for_each(|v| f.allowed.set(v, true)),
            "allow-rem" => vlans().iter().for_each(|v| f.allowed.set(v, false)),
            "allow-exc" => {
                f.allowed = Vlans::all();
                vlans().iter().for_each(|v| f.allowed.set(v, false));
            }
            "allow-all" => f.allowed = Vlans::all(),
            "allow-none" => f.allowed = Vlans::none(),
            _ => return err("unsupported", NOT_YET),
        }
        ok(note)
    }

    fn ios_ping(&mut self, d: usize, a: &[String]) -> Reply {
        let Ok(dst) = a[0].parse::<Ip>() else {
            return rejected(format!("% Unrecognized host or address, or protocol not running.\n% netzy has no DNS yet: use the IP address of {}.", a[0]));
        };
        let (mut spec, mut count) = (ProbeSpec::to(dst), 5u16);
        let mut w = a.get(1).map(String::as_str).unwrap_or("").split_whitespace();
        while let Some(k) = w.next() {
            let k = k.to_lowercase();
            let mut v = w.next().unwrap_or("").to_string();
            let n: u32 = v.parse().unwrap_or(0);
            if "repeat".starts_with(&k) && (1..=1000).contains(&n) {
                count = n as u16;
            } else if "size".starts_with(&k) && (36..=1500).contains(&n) {
                spec.size = n as u16;
            } else if "timeout".starts_with(&k) && n <= 3600 && !v.is_empty() {
                spec.timeout = n as u64 * 1_000_000;
            } else if "source".starts_with(&k) && !v.is_empty() {
                if v.chars().all(|c| c.is_ascii_alphabetic()) {
                    v += w.next().unwrap_or("");
                }
                let dev = &self.devices[d];
                let src = match v.parse::<Ip>() {
                    Ok(ip) => self.owns(d, ip).map(|_| ip),
                    Err(_) => dev.iface_name(&v).and_then(|n| dev.iface(&n)).filter(|&i| self.up(d, i)).and_then(|i| dev.ifaces[i].ips.first()).map(|n| n.ip),
                };
                if src.is_none() {
                    return rejected("% Invalid source. Must use same-VRF IP address or full interface name without spaces (e.g. Serial0/1)");
                }
                spec.src = src;
            } else {
                return rejected("% ping takes: repeat 1-1000, size 36-1500, timeout 0-3600, source interface or address");
            }
        }
        let probes = self.ping(d, spec, count);
        let mut t = format!("Type escape sequence to abort.\nSending {count}, {}-byte ICMP Echos to {dst}, timeout is {} seconds:\n", spec.size, spec.timeout / 1_000_000);
        if let Some(src) = spec.src {
            t += &format!("Packet sent with a source address of {src} \n");
        }
        for (n, p) in probes.iter().enumerate() {
            if n > 0 && n % 70 == 0 {
                t.push('\n');
            }
            t.push(match p.answer {
                Answer::Reply => '!',
                Answer::Unreachable(_) => 'U',
                Answer::Exceeded => '&',
                _ => '.',
            });
        }
        let good: Vec<u64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| p.us.div_ceil(1000)).collect();
        t += &format!("\nSuccess rate is {} percent ({}/{count})", good.len() * 100 / count as usize, good.len());
        if let (Some(a), Some(b)) = (good.iter().min(), good.iter().max()) {
            t += &format!(", round-trip min/avg/max = {a}/{}/{b} ms", good.iter().sum::<u64>() / good.len() as u64);
        }
        if self.sim.storm {
            t += "\n% netzy: the switches form a loop and spanning tree is off. Switch it on: spanning-tree vlan 1-4094";
        }
        ok(t)
    }

    fn ios_trace(&mut self, d: usize, to: &str) -> Reply {
        let Ok(dst) = to.parse::<Ip>() else {
            return rejected("% Unrecognized host or address, or protocol not running.");
        };
        let spec = ProbeSpec { udp: true, timeout: 3_000_000, size: 60, ..ProbeSpec::to(dst) };
        let hops = self.traceroute(d, spec, 3, 30);
        let mut t = format!("Type escape sequence to abort.\nTracing the route to {dst}\nVRF info: (vrf in name/id, vrf out name/id)");
        for (n, hop) in hops.iter().enumerate() {
            t += &format!("\n {:>2} ", n + 1);
            let mut last = None;
            for p in hop {
                match p.from {
                    None => t += " * ",
                    Some(ip) => {
                        if last != Some(ip) {
                            t += &format!("{ip} ");
                        }
                        last = Some(ip);
                        t += if p.answer == Answer::Unreachable(1) { "!H " } else { "" };
                        t += &format!("{} msec ", p.us.div_ceil(1000));
                    }
                }
            }
        }
        ok(t)
    }
}

impl Device {
    /// `g0/1 - 4 , g0/7`, `g0/1-4`, `vlan 10 - 12`
    fn iface_range(&self, s: &str) -> Option<Vec<String>> {
        let mut out: Vec<String> = vec![];
        for part in s.split(',') {
            let part = part.replace(' ', "");
            let (first, last) = match part.split_once('-') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (part, None),
            };
            let name = self.iface_name(&first)?;
            let cut = name.rfind(|c: char| !c.is_ascii_digit())? + 1;
            let from: u32 = name[cut..].parse().ok()?;
            let to: u32 = match last {
                None => from,
                Some(l) => l.rsplit(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?,
            };
            if to < from || to - from > 512 {
                return None;
            }
            for n in from..=to {
                let one = format!("{}{n}", &name[..cut]);
                self.iface(&one)?;
                if !out.contains(&one) {
                    out.push(one);
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }
}
