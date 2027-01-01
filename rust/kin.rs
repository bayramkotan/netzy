//! Vendors that speak nearly like Cisco IOS: Ruijie RGOS, Dell OS10 and ZTE ZXR10.
//! Their tables, texts and lists are made from those of Cisco: what differs is written here, the rest is the same.
use crate::grammar::Cmd;
use crate::ios::{At, Reply, Session, ARISTA, CMDS};
use crate::model::*;
use crate::net::*;
use crate::sim::MAC_AGE;
use std::sync::OnceLock;

impl Vendor {
    /// Whose words this one's are made from: Cisco for its close relatives, everybody else is their own.
    pub fn kin(self) -> Vendor {
        match self {
            Vendor::Ruijie | Vendor::Dell | Vendor::Zte => Vendor::Cisco,
            v => v,
        }
    }
    pub fn is_kin(self) -> bool {
        self.kin() != self
    }
    /// Even translation and addresses from a server are said like at Cisco.
    pub fn twin(self) -> Vendor {
        if self == Vendor::Ruijie { Vendor::Cisco } else { self }
    }
    /// A spanning tree for every VLAN.
    pub fn many_trees(self) -> bool {
        matches!(self, Vendor::Cisco | Vendor::Dell)
    }
    /// Who logs in may do everything at once.
    pub fn direct(self) -> bool {
        matches!(self, Vendor::Aruba | Vendor::Dell)
    }
}

/// Modes that only the relatives have. S s: VLANs of ports, Q q: spanning tree, A a: LACP, H h: VRRP, J j: tags of
/// subinterfaces, W: LLDP (all ZTE; the small letter is a port inside). N n: a neighbour of BGP and what it says of IPv4 (Dell).
const OWN: &str = "SsQqAaHhJjWwNn12345";
pub(crate) const MODES: &[(char, &str)] = &[
    ('S', "switchvlan"), ('s', "switchvlan port"), ('Q', "spantree"), ('q', "spantree port"), ('A', "lacp"), ('a', "lacp port"), ('H', "vrrp"), ('h', "vrrp port"),
    ('J', "vlan tags"), ('j', "vlan tags port"), ('W', "lldp"), ('w', "lldp port"), ('1', "dhcp"), ('2', "dhcp interface"), ('3', "gre-config"), ('4', "gre-config interface"), ('5', "dhcp relay group"), ('N', "bgp neighbor"), ('n', "bgp neighbor ipv4"), ('G', "vrrp group"),
];

static RUIJIE: &[Cmd] = crate::commands! {
    "UP" "" "show interface" "sh-int"
    "UP" "" "show interface IFACE" "sh-int"
    "UP" "" "show interface description" "sh-int-desc"
    "UP" "sl" "show interface status" "sh-int-status"
    "UP" "sl" "show mac-address-table" "sh-mac"
    "UP" "sl" "show mac-address-table dynamic" "sh-mac"
    "UP" "sl" "show mac-address-table vlan <1-4094>" "sh-mac-vlan"
    "UP" "sl" "show mac-address-table interface IFACE" "sh-mac-if"
    "P" "sl" "clear mac-address-table dynamic" "clear-mac"
    "UP" "" "show aggregateport summary" "kr-lag"
    "UP" "rl" "show ip ospf neighbor" "kr-near"
    "C" "" "lldp enable" "ll-on"
    "C" "" "no lldp enable" "ll-off"
    "I" "" "lldp enable" "ll-both"
    "I" "" "no lldp enable" "ll-none"
    "I" "" "lldp mode txrx" "ll-both"
    "I" "" "lldp mode tx" "ll-only-tx"
    "I" "" "lldp mode rx" "ll-only-rx"
    "I" "" "no lldp mode" "ll-both"
    "I" "" "port-group <1-128>" "lg-on"
    "I" "" "port-group <1-128> mode active" "lg-active"
    "I" "" "port-group <1-128> mode passive" "lg-passive"
    "I" "" "no port-group" "lg-no"
    "C" "sl" "spanning-tree" "p-stp-on"
    "C" "sl" "no spanning-tree" "p-stp-off"
    "C" "sl" "spanning-tree mode stp" "p-stp-mode-stp"
    "C" "sl" "spanning-tree mode rstp" "p-stp-mode-rstp"
    "C" "sl" "spanning-tree mode mstp" "p-stp-mode-mstp"
    "C" "sl" "no spanning-tree mode" "p-stp-mode-mstp"
    "C" "sl" "spanning-tree priority <0-61440>" "p-stp-prio"
    "C" "sl" "no spanning-tree priority" "p-stp-no-prio"
    "C" "sl" "spanning-tree mst <0-0> priority <0-61440>" "p-stp-prio"
    "C" "sl" "no spanning-tree mst <0-0> priority" "p-stp-no-prio"
    "I" "rl" "ipv6 nd suppress-ra" "v6i-quiet"
    "I" "rl" "no ipv6 nd suppress-ra" "v6i-speak"
};
static NOT_RUIJIE: &[&str] = &[
    "logging buffered",
    "cdp ", "show cdp", "lldp run", "lldp transmit", "lldp receive", "standby", "show standby", "encr ", "ip inspect", "show ip inspect", "switchport mode dynamic", "switchport nonegotiate", "switchport trunk encapsulation", "spanning-tree mode", "spanning-tree extend", "spanning-tree vlan",
    "channel-group", "show etherchannel", "ipv6 unicast-routing", "ipv6 nd ra", "show ip ospf neighbor", "show mac", "clear mac", "match interface",
];

static DELL: &[Cmd] = crate::commands! {
    "P" "" "configure" "conf"
    "P" "" "enable" "nothing"
    "P" "" "show running-configuration" "sh-run"
    "P" "" "show running-configuration interface IFACE" "sh-run-if"
    "P" "" "show startup-configuration" "sh-start"
    "P" "" "copy running-configuration startup-configuration" "save"
    "P" "" "delete startup-configuration" "erase"
    "UP" "" "show interface" "sh-int"
    "UP" "" "show interface IFACE" "sh-int"
    "UP" "" "show interface description" "sh-int-desc"
    "UP" "" "show interface status" "kd-status"
    "UP" "" "show ip interface brief" "kd-brief"
    "UP" "" "show ip arp" "kd-arp"
    "UP" "sl" "show vlan" "kd-vlan"
    "UP" "sl" "show vlan id <1-4093>" "kd-vlan"
    "UP" "sl" "show mac address-table" "kd-mac"
    "UP" "" "show lldp neighbors" "kd-lldp"
    "UP" "rl" "show ip route" "kd-route"
    "UP" "rl" "show ip ospf neighbor" "kd-near"
    "UP" "" "show port-channel summary" "ld-show"
    "C" "" "lldp enable" "ll-on"
    "C" "" "no lldp enable" "ll-off"
    "I" "sl" "vlan-name WORD" "kn-vname"
    "I" "sl" "no vlan-name" "kn-no-vname"
    "I" "sl" "switchport mode access" "sw-access"
    "I" "sl" "switchport mode trunk" "kn-dl-trunk"
    "I" "sl" "no switchport mode" "sw-access"
    "I" "sl" "switchport access vlan <1-4093>" "kn-dl-access"
    "I" "sl" "no switchport access vlan" "kn-dl-no-access"
    "I" "sl" "switchport trunk allowed vlan VLANS" "allow-add"
    "I" "sl" "no switchport trunk allowed vlan VLANS" "allow-rem"
    "I" "sl" "spanning-tree port type edge" "p-edge"
    "I" "sl" "no spanning-tree port type edge" "p-no-edge"
    "I" "rl" "ip ospf passive" "p-if-quiet"
    "I" "rl" "no ip ospf passive" "p-if-no-quiet"
    "I" "rl" "ipv6 ospf passive" "v6i-ifquiet"
    "I" "rl" "no ipv6 ospf passive" "v6i-no-ifquiet"
    "I" "rl" "mode gre-ipv4" "tn-gre"
    "I" "rl" "vrrp-group <1-255>" "vr-enter"
    "I" "rl" "no vrrp-group <1-255>" "vr-no-group"
    "G" "rl" "virtual-address A.B.C.D" "vrg-ip"
    "G" "rl" "no virtual-address A.B.C.D" "vrg-no-ip"
    "G" "rl" "priority <1-254>" "vrg-prio"
    "G" "rl" "no priority" "vrg-no-prio"
    "G" "rl" "preempt" "vrg-preempt"
    "G" "rl" "no preempt" "vrg-no-preempt"
    "I" "rl" "ipv6 nd send-ra" "v6i-speak"
    "I" "rl" "no ipv6 nd send-ra" "v6i-quiet"
    "C" "rl" "router ospfv3 <1-65535>" "v6-ospf"
    "C" "rl" "no router ospfv3 <1-65535>" "v6-no-ospf"
    "C" "" "ip access-list WORD" "acl-ext"
    "C" "" "no ip access-list WORD" "acl-no"
    "L" "" "seq <1-2147483647> LINE" "acl-seq"
    "L" "" "no seq <1-2147483647>" "acl-no-seq"
    "C" "" "ip dhcp server" "sv-server-vrf"
    "C" "" "no ip dhcp server" "sv-no-server"
    "D" "" "pool WORD" "sv-pool"
    "D" "" "no pool WORD" "sv-no-pool"
    "D" "" "network PREFIX" "sv-net-p"
    "D" "" "range A.B.C.D A.B.C.D" "sv-range"
    "D" "" "no range A.B.C.D A.B.C.D" "sv-no-range"
    "D" "" "no disable" "sv-on"
    "D" "" "disable" "sv-off"
    "UP" "" "show ip dhcp binding" "sv-show-lease"
    "B" "rl" "router-id A.B.C.D" "bg-id"
    "B" "rl" "no router-id" "bg-no-id"
    "B" "rl" "no router-id A.B.C.D" "bg-no-id"
    "B" "rl" "timers <0-65535> <0-65535>" "bg-timers"
    "B" "rl" "no timers" "bg-no-timers"
    "B" "rl" "neighbor A.B.C.D" "kn-peer"
    "B" "rl" "no neighbor A.B.C.D" "bg-no-peer"
    "B" "rl" "redistribute ospf <1-65535>" "bg-ospf"
    "N" "rl" "remote-as <1-4294967295>" "bg-peer"
    "N" "rl" "no shutdown" "bg-no-shut"
    "N" "rl" "shutdown" "bg-shut"
    "N" "rl" "description LINE" "bg-desc"
    "N" "rl" "no description" "bg-no-desc"
    "N" "rl" "password LINE" "bg-key"
    "N" "rl" "no password" "bg-no-key"
    "N" "rl" "ebgp-multihop <1-255>" "bg-hops"
    "N" "rl" "no ebgp-multihop" "bg-no-hops"
    "N" "rl" "update-source IFACE" "bg-source"
    "N" "rl" "no update-source" "bg-no-source"
    "N" "rl" "timers <0-65535> <0-65535>" "bg-timer"
    "N" "rl" "no timers" "bg-no-timer"
    "N" "rl" "weight <0-65535>" "bg-weight"
    "N" "rl" "no weight" "bg-no-weight"
    "N" "rl" "route-reflector-client" "bg-client"
    "N" "rl" "no route-reflector-client" "bg-no-client"
    "N" "rl" "send-community" "bg-comm"
    "N" "rl" "no send-community" "bg-no-comm"
    "N" "rl" "address-family ipv4 unicast" "kn-peer-af"
    "n" "rl" "activate" "bg-on-peer"
    "n" "rl" "no activate" "bg-no-on"
    "n" "rl" "next-hop-self" "bg-self"
    "n" "rl" "no next-hop-self" "bg-no-self"
    "n" "rl" "default-originate" "bg-default"
    "n" "rl" "no default-originate" "bg-no-default"
    "n" "rl" "soft-reconfiguration inbound" "bg-soft"
    "n" "rl" "no soft-reconfiguration inbound" "bg-no-soft"
    "n" "rl" "route-map WORD in" "bg-min"
    "n" "rl" "no route-map WORD in" "bg-no-min"
    "n" "rl" "route-map WORD out" "bg-mout"
    "n" "rl" "no route-map WORD out" "bg-no-mout"
    "n" "rl" "distribute-list WORD in" "bg-pin"
    "n" "rl" "no distribute-list WORD in" "bg-no-pin"
    "n" "rl" "distribute-list WORD out" "bg-pout"
    "n" "rl" "no distribute-list WORD out" "bg-no-pout"
};
static NOT_DELL: &[&str] = &[
    "logging buffered",
    "name", "name WORD", "enable", "disable", "cdp ", "show cdp", "lldp run", "standby", "show standby", "crypto ", "show crypto", "tunnel protection", "tunnel mode", "encryption", "encr", "hash", "authentication", "group", "lifetime", "mode ", "set transform-set",
    "set pfs", "set security", "ip inspect", "show ip inspect", "switchport mode", "switchport nonegotiate", "switchport trunk", "switchport access", "spanning-tree extend", "spanning-tree portfast", "show etherchannel", "vlan VLANS",
    "ipv6 unicast-routing", "ipv6 nd ra", "ipv6 router", "match interface", "ip nat", "show ip nat", "clear ip nat", "ip dhcp", "service dhcp", "show ip dhcp pool", "show ip dhcp binding", "network", "lease", "domain-name",
    "ip address A.B.C.D", "ip route A.B.C.D", "ip default-gateway", "ip routing", "ip access-list", "access-list", "<1-2147483647>", "show interfaces", "show ip interface", "show ip arp", "show arp", "show vlan", "show mac", "show lldp neighbors",
    "show ip route", "show ip ospf neighbor", "show running-config", "show startup-config", "copy running-config", "erase startup-config", "write erase", "neighbor", "bgp ", "timers bgp", "aggregate-address A.B.C.D", "vrrp", "passive-interface",
    "ip domain", "no synchronization", "synchronization", "auto-summary", "redistribute static subnets", "redistribute connected subnets",
];

static ZTE: &[Cmd] = crate::commands! {
    "UP" "" "show interface" "sh-int"
    "UP" "" "show interface IFACE" "sh-int"
    "UP" "" "show interface brief" "kz-brief"
    "UP" "" "show ip interface brief" "kz-ip"
    "UP" "rl" "show ip forwarding route" "kz-route"
    "UP" "rl" "show ip forwarding route static" "kz-route-s"
    "UP" "rl" "show ip forwarding route ospf" "kz-route-o"
    "UP" "rl" "show ip forwarding route bgp" "kz-route-b"
    "UP" "rl" "show ip forwarding route A.B.C.D" "kz-route"
    "UP" "sl" "show vlan" "kz-vlan"
    "UP" "sl" "show vlan id <1-4094>" "kz-vlan"
    "UP" "sl" "show mac table" "sh-mac"
    "UP" "rl" "show ip ospf neighbor" "kz-near"
    "UP" "" "show lldp neighbor" "kz-lldp"
    "UP" "" "show lldp neighbor brief" "kz-lldp"
    "UP" "" "show lldp neighbor interface IFACE" "ls-detail"
    "UP" "sl" "show spantree instance <0-0>" "kz-stp"
    "UP" "" "show lacp <1-128> internal" "kz-lacp"
    "UP" "rl" "show ip bgp route" "sb-table"
    "UP" "rl" "show ip bgp neighbor" "sb-nei"
    "UP" "" "show ipv4-access-lists" "acl-show"
    "C" "" "lldp" "kn-W"
    "W" "" "lldp enable" "ll-on"
    "W" "" "lldp disable" "ll-off"
    "W" "" "interface IFACE" "kn-in"
    "w" "" "lldp enable" "ll-both"
    "w" "" "lldp disable" "ll-none"
    "w" "" "lldp-rx enable" "ll-rx"
    "w" "" "lldp-rx disable" "ll-no-rx"
    "w" "" "lldp-tx enable" "ll-tx"
    "w" "" "lldp-tx disable" "ll-no-tx"
    "C" "sl" "switchvlan-configuration" "kn-S"
    "S" "sl" "vlan VLANS" "vlan"
    "S" "sl" "no vlan VLANS" "no-vlan"
    "S" "sl" "interface IFACE" "kn-in"
    "Is" "sl" "switchport mode access" "sw-access"
    "Is" "sl" "switchport mode trunk" "kn-zt-trunk"
    "Is" "sl" "no switchport mode" "sw-access"
    "Is" "sl" "switchport access vlan <1-4094>" "sw-vlan"
    "Is" "sl" "no switchport access vlan" "no-sw-vlan"
    "Is" "sl" "switchport trunk vlan VLANS" "allow-add"
    "Is" "sl" "no switchport trunk vlan VLANS" "allow-rem"
    "Is" "sl" "switchport trunk native vlan <1-4094>" "sw-native"
    "Is" "sl" "no switchport trunk native vlan" "no-sw-native"
    "V" "sl" "switchport pvid IFACE" "kn-pvid"
    "I" "l" "switch attribute disable" "sw-off"
    "I" "l" "switch attribute enable" "sw-on"
    "C" "sl" "spantree" "kn-Q"
    "Q" "sl" "enable" "p-stp-on"
    "Q" "sl" "disable" "p-stp-off"
    "Q" "sl" "mode sstp" "p-stp-mode-stp"
    "Q" "sl" "mode rstp" "p-stp-mode-rstp"
    "Q" "sl" "mode mstp" "p-stp-mode-mstp"
    "Q" "sl" "mst priority <0-61440> instance <0-0>" "kn-mst"
    "Q" "sl" "no mst priority instance <0-0>" "p-stp-no-prio"
    "Q" "sl" "interface IFACE" "kn-in"
    "q" "sl" "edged-port enable" "p-edge"
    "q" "sl" "edged-port disable" "p-no-edge"
    "q" "sl" "mst path-cost <1-2000000> instance <0-0>" "kn-cost"
    "q" "sl" "no mst path-cost instance <0-0>" "p-no-stp-cost"
    "q" "sl" "mst priority <0-240> instance <0-0>" "kn-prio"
    "q" "sl" "no mst priority instance <0-0>" "p-no-port-prio"
    "C" "" "lacp" "kn-A"
    "A" "" "interface IFACE" "kn-in"
    "a" "" "lacp mode 802.3ad" "nothing"
    "a" "" "lacp mode on" "nothing"
    "Ia" "" "smartgroup <1-128> mode active" "lg-active"
    "Ia" "" "smartgroup <1-128> mode passive" "lg-passive"
    "Ia" "" "smartgroup <1-128> mode on" "lg-on"
    "Ia" "" "no smartgroup <1-128>" "lg-no"
    "C" "rl" "vrrp" "kn-H"
    "H" "rl" "interface IFACE" "kn-in"
    "h" "rl" "vrrp <1-255> ipv4 A.B.C.D" "vr-ip"
    "h" "rl" "no vrrp <1-255> ipv4 A.B.C.D" "vr-no-ip"
    "h" "rl" "vrrp <1-255> priority <1-254>" "vr-prio"
    "h" "rl" "no vrrp <1-255> priority" "vr-no-prio"
    "h" "rl" "vrrp <1-255> preempt" "vr-preempt"
    "h" "rl" "no vrrp <1-255> preempt" "vr-no-preempt"
    "h" "rl" "no vrrp <1-255>" "vr-no-group"
    "C" "r" "vlan-configuration" "kn-J"
    "J" "r" "interface IFACE" "kn-in"
    "j" "r" "encapsulation-dot1q <1-4094>" "dot1q"
    "j" "r" "no encapsulation-dot1q <1-4094>" "no-dot1q"
    "C" "" "ipv4-access-list WORD" "acl-ext"
    "C" "" "no ipv4-access-list WORD" "acl-no"
    "L" "" "rule <1-2147483647> LINE" "acl-seq"
    "L" "" "no rule <1-2147483647>" "acl-no-seq"
    "C" "" "ipv4-access-group interface IFACE ingress WORD" "kn-acl-in"
    "C" "" "ipv4-access-group interface IFACE egress WORD" "kn-acl-out"
    "C" "" "no ipv4-access-group interface IFACE ingress WORD" "kn-no-acl-in"
    "C" "" "no ipv4-access-group interface IFACE egress WORD" "kn-no-acl-out"
    "R" "rl" "notify default route" "p-default"
    "R" "rl" "notify default route always" "p-default-always"
    "R" "rl" "no notify default route" "p-no-default"
    "B" "rl" "network A.B.C.D MASK" "kn-net"
    "B" "rl" "no network A.B.C.D MASK" "kn-no-net"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit A.B.C.D <0-32>" "ru-pl-psm"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit A.B.C.D <0-32> le <0-32>" "ru-pl-psml"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit A.B.C.D <0-32> ge <0-32>" "ru-pl-psmg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> permit A.B.C.D <0-32> ge <0-32> le <0-32>" "ru-pl-psmgl"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny A.B.C.D <0-32>" "ru-pl-dsm"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny A.B.C.D <0-32> le <0-32>" "ru-pl-dsml"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny A.B.C.D <0-32> ge <0-32>" "ru-pl-dsmg"
    "C" "rl" "ip prefix-list WORD seq <1-4294967295> deny A.B.C.D <0-32> ge <0-32> le <0-32>" "ru-pl-dsmgl"
    "M" "rl" "match ip address prefix-list WORD" "ru-prefix"
    "M" "rl" "no match ip address prefix-list" "ru-no-prefix"
    "M" "rl" "no match ip address prefix-list WORD" "ru-no-prefix"
    "C" "rl" "no ip prefix-list WORD" "ru-no-pl"
    "C" "rl" "no ip prefix-list WORD seq <1-4294967295>" "ru-no-pl-s"
    "I" "rl" "ipv6 nd suppress-ra" "v6i-quiet"
    "I" "rl" "no ipv6 nd suppress-ra" "v6i-speak"
    "C" "rl" "gre-config" "kn-3"
    "3" "rl" "interface IFACE" "kn-in"
    "4" "rl" "tunnel mode ip" "tn-gre"
    "4" "rl" "tunnel source ipv4 A.B.C.D" "tn-src"
    "4" "rl" "no tunnel source" "tn-no-src"
    "4" "rl" "tunnel destination ipv4 A.B.C.D" "tn-dst"
    "4" "rl" "no tunnel destination" "tn-no-dst"
    "C" "rl" "ip nat start" "nothing"
    "C" "rl" "no ip nat start" "nothing"
    "I" "rl" "ip nat inside" "sv-inside"
    "I" "rl" "ip nat outside" "sv-outside"
    "I" "rl" "no ip nat inside" "sv-no-side"
    "I" "rl" "no ip nat outside" "sv-no-side"
    "C" "rl" "ip nat inside source list WORD interface IFACE overload" "sv-nat"
    "C" "rl" "no ip nat inside source list WORD interface IFACE overload" "sv-no-nat"
    "C" "rl" "no ip nat inside source list WORD" "sv-no-nat"
    "C" "rl" "ip nat inside source static A.B.C.D A.B.C.D" "dr-1"
    "C" "rl" "no ip nat inside source static A.B.C.D A.B.C.D" "dr-no-1"
    "C" "rl" "ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-t"
    "C" "rl" "no ip nat inside source static tcp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-no-t"
    "C" "rl" "ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-u"
    "C" "rl" "no ip nat inside source static udp A.B.C.D <1-65535> A.B.C.D <1-65535>" "dr-no-u"
    "UP" "rl" "show ip nat translations" "sv-show-nat"
    "P" "rl" "clear ip nat translations *" "sv-clear-nat"
    "C" "" "ip pool WORD" "sv-pool"
    "C" "" "no ip pool WORD" "sv-no-pool"
    "C" "" "ip dhcp pool WORD" "sv-pool"
    "C" "" "no ip dhcp pool WORD" "sv-no-pool"
    "D" "" "range A.B.C.D A.B.C.D MASK" "sv-range-mask"
    "D" "" "no range A.B.C.D A.B.C.D MASK" "sv-no-range"
    "D" "" "no range A.B.C.D A.B.C.D" "sv-no-range"
    "D" "" "exclude A.B.C.D" "sv-skip"
    "D" "" "exclude A.B.C.D A.B.C.D" "sv-skip"
    "D" "" "no exclude A.B.C.D" "sv-no-skip"
    "D" "" "no exclude A.B.C.D A.B.C.D" "sv-no-skip"
    "D" "" "ip-pool WORD" "sv-from"
    "D" "" "no ip-pool WORD" "nothing"
    "D" "" "default-router A.B.C.D" "sv-gw"
    "D" "" "no default-router" "sv-no-gw"
    "D" "" "dns-server A.B.C.D" "sv-dns"
    "D" "" "dns-server A.B.C.D A.B.C.D" "sv-dns"
    "D" "" "no dns-server" "sv-no-dns"
    "C" "" "ip dhcp policy <1-32> <1-32>" "kn-policy"
    "C" "" "no ip dhcp policy <1-32> <1-32>" "nothing"
    "D" "" "dhcp-pool WORD" "nothing"
    "D" "" "no dhcp-pool WORD" "nothing"
    "C" "" "ip dhcp relay server group <1-16>" "kn-5"
    "C" "" "no ip dhcp relay server group <1-16>" "kn-no-group"
    "5" "" "server <1-8> A.B.C.D" "kn-server"
    "5" "" "no server <1-8>" "kn-no-server"
    "5" "" "no server <1-8> A.B.C.D" "kn-no-server"
    "C" "" "dhcp" "kn-1"
    "1" "" "enable" "sv-on"
    "1" "" "disable" "sv-off"
    "1" "" "interface IFACE" "kn-in"
    "2" "" "mode server" "sv-serve"
    "2" "" "mode relay" "sv-no-serve"
    "2" "" "no mode" "kn-no-mode"
    "2" "" "policy <1-32>" "nothing"
    "2" "" "no policy <1-32>" "nothing"
    "2" "" "relay agent A.B.C.D" "nothing"
    "2" "" "no relay agent" "nothing"
    "2" "" "no relay agent A.B.C.D" "nothing"
    "2" "" "relay server group <1-16>" "kn-relay"
    "2" "" "no relay server group <1-16>" "kn-no-relay"
    "UP" "" "show ip dhcp pool" "sv-show-pool"
    "UP" "" "show ip dhcp server user" "sv-show-lease"
    "P" "" "clear ip dhcp server user" "sv-clear-lease"
};
static NOT_ZTE: &[&str] = &[
    "logging buffered",
    "cdp ", "show cdp", "lldp run", "lldp transmit", "lldp receive", "show lldp neighbors", "standby", "show standby", "crypto ", "show crypto", "tunnel ", "encryption", "encr", "hash", "authentication", "group", "lifetime", "mode ", "set transform-set", "set pfs", "set security",
    "ip inspect", "show ip inspect", "switchport", "spanning-tree", "show spanning-tree", "show etherchannel", "channel-group", "vlan VLANS", "ipv6 unicast-routing", "ipv6 nd ra", "match interface", "match ip address WORD", "match ip address", "ip nat", "show ip nat", "clear ip nat", "ip dhcp",
    "service dhcp", "show ip dhcp", "clear ip dhcp", "default-router", "dns-server", "lease", "domain-name", "network A.B.C.D MASK", "ip helper-address", "ip default-gateway", "ip routing", "ip access", "access-list", "<1-2147483647>",
    "permit LINE", "deny LINE", "remark", "show access-lists", "show ip access-lists", "clear access-list", "show interfaces", "show ip interface", "show ip route", "show ip ospf neighbor", "show mac", "clear mac", "show vlan", "vrrp <1-255>",
    "default-information", "encapsulation", "network A.B.C.D mask", "neighbor WORD", "neighbor A.B.C.D peer-group",
    "neighbor A.B.C.D send", "neighbor A.B.C.D activate", "address-family", "exit-address-family", "bgp default", "ip prefix-list", "show ip bgp neighbors",
    "ip domain", "synchronization", "auto-summary", "redistribute static subnets", "redistribute connected subnets", "show bgp",
];

fn made(own: &'static [Cmd], not: &[&str], v: Vendor) -> Vec<Cmd> {
    let mut out: Vec<Cmd> = vec![];
    for c in CMDS {
        let bare = c.pat.strip_prefix("no ").unwrap_or(c.pat);
        let gone = not.iter().any(|n| bare == *n || bare.starts_with(n) && !matches!(*n, "enable" | "disable" | "network" | "name"));
        // ZTE has pools of its own.
        if gone || v == Vendor::Zte && c.modes == "D" || c.id == "later" || own.iter().any(|o| o.pat == c.pat && o.modes.chars().any(|m| c.modes.contains(m))) {
            continue;
        }
        // What works everywhere works in the sections of the relatives too, and their layer 2 switches have routes.
        let modes = if c.modes.contains("CIVRL") { Box::leak(format!("{}{OWN}", c.modes).into_boxed_str()) } else { c.modes };
        let only = if c.pat.starts_with("ip route") || c.pat.starts_with("no ip route") || c.pat.starts_with("show ip route") { "" } else { c.only };
        out.push(Cmd { modes, only, ..*c });
    }
    if v == Vendor::Dell {
        // Addresses with their length are written as at Arista.
        for c in ARISTA.iter().filter(|c| c.id.ends_with("-p") && !c.pat.contains(" name ") && !c.id.starts_with("p-") || c.id.starts_with("bg-") && c.pat.contains("PREFIX")) {
            out.push(Cmd { ..*c });
        }
    }
    out.extend(own.iter().map(|c| Cmd { ..*c }));
    out
}

/// The table of a relative.
pub(crate) fn table(v: Vendor) -> &'static [Cmd] {
    static T: [OnceLock<Vec<Cmd>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    match v {
        Vendor::Ruijie => T[0].get_or_init(|| made(RUIJIE, NOT_RUIJIE, v)),
        Vendor::Dell => T[1].get_or_init(|| made(DELL, NOT_DELL, v)),
        _ => T[2].get_or_init(|| made(ZTE, NOT_ZTE, v)),
    }
}

/// Is there a section with commands of its own at this one?
pub(crate) fn section(v: Vendor, kind: Kind, mode: char) -> bool {
    let k = match kind {
        Kind::Router => 'r',
        Kind::Switch => 's',
        _ => 'l',
    };
    if matches!(mode, '6'..='9') {
        return kind != Kind::Switch && crate::igp::commands(v).iter().any(|c| c.modes.contains(mode));
    }
    table(v).iter().any(|c| c.modes.len() <= 2 && c.modes.contains(mode) && (c.only.is_empty() || c.only.contains(k)))
}

// ---- names ----

/// `GigabitEthernet 0/1`: Ruijie sets the number apart.
pub(crate) fn apart(name: &str) -> String {
    let cut = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
    format!("{} {}", &name[..cut], &name[cut..]).trim_end().into()
}

pub(crate) fn prompt(d: &Device, s: &Session, h: &str) -> Option<String> {
    let one = |v: &Vec<String>| v.len() == 1;
    let text = match d.vendor {
        Vendor::Ruijie => match &s.at {
            At::If(v) if one(v) => format!("config-if-{}", apart(&v[0])),
            At::Map(..) => "config-route-map".into(),
            _ => return None,
        },
        Vendor::Dell => {
            let short = |n: &str| {
                let n = n.replace("ethernet", "eth");
                n.strip_prefix("vlan").map(|x| format!("vl-{x}")).or(n.strip_prefix("port-channel").map(|x| format!("po-{x}"))).or(n.strip_prefix("loopback").map(|x| format!("lo-{x}"))).or(n.strip_prefix("tunnel").map(|x| format!("tunnel-{x}"))).unwrap_or(n)
            };
            match &s.at {
                At::User => return Some(format!("{h}#")),
                At::If(v) if one(v) => format!("conf-if-{}", short(&v[0])),
                At::If(_) => "conf-range".into(),
                At::Gate(v, n) => format!("conf-{}-vrid-{n}", short(&v[0])),
                At::Router(n) => format!("config-router-ospf-{n}"),
                At::Ospf6(n) => format!("config-router-ospfv3-{n}"),
                At::Bgp(_) if !s.path.is_empty() => "configure-router-bgpv4-af".into(),
                At::Bgp(n) => format!("config-router-bgp-{n}"),
                At::Kin('N', _) => "config-router-neighbor".into(),
                At::Kin(..) => "config-router-bgp-neighbor-af".into(),
                At::Acl(_) => "config-ipv4-acl".into(),
                At::Acl6(_) => "config-ipv6-acl".into(),
                At::Pool(n) => if n.is_empty() { "config-dhcp".into() } else { format!("config-dhcp-{n}") },
                _ => return None,
            }
        }
        _ => match &s.at {
            At::If(v) if one(v) => format!("config-if-{}", v[0]),
            At::Vlan(v) => format!("config-swvlan-sub-{}", v[0]),
            At::Router(n) => format!("config-ospf-{n}"),
            At::Bgp(_) => "config-bgp".into(),
            At::Acl(_) => "config-ipv4-acl".into(),
            At::Pool(n) => if n.is_empty() { "config-dhcp-policy".into() } else { "config-ip-pool".into() },
            At::Map(..) => "config-route-map".into(),
            At::Kin(c, v) => {
                let word = match c.to_ascii_uppercase() {
                    'S' => "config-swvlan",
                    'Q' => "config-stp",
                    'A' => "config-lacp",
                    'H' => "config-vrrp",
                    'J' => "config-vlan",
                    '1' | '2' => "config-dhcp",
                    '3' | '4' => "config-gre",
                    '5' => return Some(format!("{h}(config-dhcp-relay-group-{})#", v[0])),
                    _ => "config-lldp",
                };
                v.first().map(|n| format!("{word}-if-{n}")).unwrap_or(word.into())
            }
            _ => return None,
        },
    };
    Some(format!("{h}({text})#"))
}

// ---- configuration text ----

/// The lines of the spanning tree for the whole device; None: as at Cisco.
pub(crate) fn stp_config(d: &Device, compact: bool) -> Option<Vec<String>> {
    let on = d.stp.off == Vlans::none();
    let prio = d.stp.prio.get(&0);
    let mut t = vec![];
    match d.vendor {
        Vendor::Ruijie => {
            if on {
                t.push("spanning-tree".to_string());
            }
            if !compact && on || d.stp.mode != "mstp" {
                t.push(format!("spanning-tree mode {}", d.stp.mode));
            }
            t.extend(prio.map(|p| if d.stp.mode == "mstp" { format!("spanning-tree mst 0 priority {p}") } else { format!("spanning-tree priority {p}") }));
        }
        Vendor::Zte => {
            let own = |f: &&Iface| f.edge || f.stp_cost.is_some() || f.stp_prio.is_some();
            if on || d.stp.mode != "mstp" || prio.is_some() || d.ifaces.iter().any(|f| own(&f)) {
                t.push("spantree".into());
                if on {
                    t.push(" enable".into());
                }
                if d.stp.mode != "mstp" {
                    t.push(format!(" mode {}", if d.stp.mode == "stp" { "sstp" } else { d.stp.mode }));
                }
                t.extend(prio.map(|p| format!(" mst priority {p} instance 0")));
                for f in d.ifaces.iter().filter(own) {
                    t.push(format!(" interface {}", f.name));
                    if f.edge {
                        t.push("  edged-port enable".into());
                    }
                    t.extend(f.stp_cost.map(|c| format!("  mst path-cost {c} instance 0")));
                    t.extend(f.stp_prio.map(|c| format!("  mst priority {c} instance 0")));
                }
            }
        }
        _ => return None,
    }
    if !t.is_empty() {
        t.push("!".into());
    }
    Some(t)
}

fn net_of(ip: &str, mask: &str) -> Option<Net> {
    Some(Net::new(ip.parse().ok()?, len_of(mask.parse().ok()?)?))
}

/// The ports of a switch in the words of Dell and ZTE, which start with nothing but the VLAN without a tag.
fn port_lines(d: &Device, f: &Iface) -> Vec<String> {
    let mut t = vec![];
    let dell = d.vendor == Vendor::Dell;
    if f.mode == Mode::Trunk {
        t.push("switchport mode trunk".to_string());
        let mut more = f.allowed.clone();
        if dell {
            more.set(f.native, false);
            if f.native != 1 {
                t.push(format!("switchport access vlan {}", f.native));
            } else if !f.allowed.has(1) {
                t.push("no switchport access vlan".into());
            }
        } else if f.native != 1 {
            t.push(format!("switchport trunk native vlan {}", f.native));
        }
        if more != Vlans::none() && (dell || !more.iter().eq([1])) {
            t.push(format!("switchport trunk {}vlan {more}", if dell { "allowed " } else { "" }));
        }
        if !dell && !more.has(1) {
            t.push("no switchport trunk vlan 1".into());
        }
    } else if f.access != 1 {
        t.push(format!("switchport access vlan {}", f.access));
    }
    t
}

/// From the lines Cisco would have to those of this vendor. `d` tells what the lines do not say.
pub(crate) fn out(d: &Device, lines: Vec<String>) -> Vec<String> {
    let v = d.vendor;
    // Blocks: a line that is not indented and all below it. A greeting is one line with breaks in it.
    let mut blocks: Vec<(String, Vec<String>)> = vec![];
    let mut greeting = false;
    for l in lines {
        if greeting || l.starts_with("banner motd") {
            if greeting {
                let last = blocks.last_mut().unwrap();
                last.0 += &format!("\n{l}");
            } else {
                blocks.push((l.clone(), vec![]));
            }
            greeting = l.matches("^C").count() < if greeting { 1 } else { 2 };
        } else if l.starts_with(' ') && !blocks.is_empty() {
            blocks.last_mut().unwrap().1.push(l);
        } else {
            blocks.push((l, vec![]));
        }
    }
    let mut t: Vec<String> = vec![];
    // What ZTE says in sections of their own.
    let (mut tags, mut lacp, mut sw, mut vrrp, mut groups) = (vec![], vec![], vec![], vec![], vec![]);
    let mut at = None;
    for (head, own) in blocks {
        let w: Vec<&str> = head.split(' ').collect();
        if head == "ip routing" || head == "no lldp enable" && v == Vendor::Zte || head.starts_with("spanning-tree extend") {
            continue;
        }
        if head == "!" {
            if t.last().is_some_and(|l| l != "!") {
                t.push(head);
            }
            continue;
        }
        if let (["vlan", list], true) = (&w[..], v != Vendor::Dell) {
            for x in Vlans::parse(list).iter().flat_map(|l| l.iter().collect::<Vec<_>>()) {
                if v == Vendor::Zte {
                    sw.push(format!(" vlan {x}"));
                    sw.extend(own.iter().map(|l| format!(" {l}")));
                } else {
                    t.push(format!("vlan {x}"));
                    t.extend(own.iter().cloned());
                    t.push("!".into());
                }
            }
            continue;
        }
        if w[0] == "vlan" {
            continue; // Dell says it at the interface of the VLAN
        }
        if let Some(name) = head.strip_prefix("interface ") {
            let Some(i) = d.iface(name) else { continue };
            let f = &d.ifaces[i];
            let mut p: Vec<String> = vec![];
            if let (PortKind::Svi(x), true) = (f.kind, v == Vendor::Dell) {
                p.extend(d.vlans.get(&x).filter(|n| **n != vlan_name(x)).map(|n| format!("vlan-name {n}")));
            }
            let mut ports = v != Vendor::Ruijie && d.is_switchport(i) && f.mode != Mode::Routed;
            let mut place = p.len();
            for l in &own {
                let l = &l[1..];
                let w: Vec<&str> = l.split(' ').collect();
                match &w[..] {
                    ["no", "ip", "address"] | ["switchport", "mode", "access"] | ["switchport", "nonegotiate"] | ["speed", "auto"] | ["duplex", "auto"] => {}
                    ["switchport", ..] if v != Vendor::Ruijie => {}
                    ["switchport", "mode", "dynamic", ..] => p.push("switchport mode trunk".into()),
                    ["no", "switchport"] if v == Vendor::Zte => p.push("switch attribute disable".into()),
                    ["channel-group", n, "mode", how] => match v {
                        Vendor::Ruijie => p.push(if *how == "on" { format!("port-group {n}") } else { format!("port-group {n} mode {how}") }),
                        Vendor::Dell => p.push(l.into()),
                        _ => lacp.extend([format!(" interface {name}"), format!("  smartgroup {n} mode {how}")]),
                    },
                    ["ip", "address", a, m, rest @ ..] if v == Vendor::Dell => p.extend(net_of(a, m).map(|n| [&["ip address", &n.to_string()][..], rest].concat().join(" "))),
                    ["spanning-tree", "portfast"] if v == Vendor::Dell => p.push("spanning-tree port type edge".into()),
                    ["spanning-tree", ..] if v == Vendor::Zte => {}
                    ["encapsulation", _, n, ..] if v == Vendor::Zte => tags.extend([format!(" interface {name}"), format!("  encapsulation-dot1q {n}")]),
                    ["tunnel", "mode", ..] if v == Vendor::Dell => p.push("mode gre-ipv4".into()),
                    ["ip", "access-group", a, way] if v == Vendor::Zte => groups.push(format!("ipv4-access-group interface {name} {} {a}", if *way == "in" { "ingress" } else { "egress" })),
                    ["ipv6", "traffic-filter", a, way] if v == Vendor::Zte => groups.push(format!("ipv6-access-group interface {name} {} {a}", if *way == "in" { "ingress" } else { "egress" })),
                    [.., "vrrp", _, _, _] | ["vrrp", ..] | ["no", "vrrp", ..] if v == Vendor::Zte => {
                        if vrrp.iter().all(|x: &String| *x != format!(" interface {name}")) {
                            vrrp.push(format!(" interface {name}"));
                        }
                        vrrp.push(format!("  {}", l.replacen(" ip ", " ipv4 ", 1)));
                    }
                    ["vrrp", n, what, x] if v == Vendor::Dell => {
                        let h = format!("vrrp-group {n}");
                        if !p.contains(&h) {
                            p.push(h);
                        }
                        p.push(format!(" {} {x}", if *what == "ip" { "virtual-address" } else { "priority" }));
                    }
                    ["no", "vrrp", _, "preempt"] if v == Vendor::Dell => p.push(" no preempt".into()),
                    _ => {
                        p.push(l.into());
                        if w[0] == "description" {
                            place = p.len();
                        }
                    }
                }
            }
            if ports && f.bundle.is_some() && f.kind == PortKind::Physical {
                ports = false; // the bundle says it
            }
            if ports {
                let l = port_lines(d, f);
                if v == Vendor::Dell {
                    p.splice(place..place, l);
                } else if !l.is_empty() {
                    sw.push(format!(" interface {name}"));
                    sw.extend(l.into_iter().map(|x| format!("  {x}")));
                }
            }
            if f.ospf_passive == Some(true) && v == Vendor::Dell {
                p.push("ip ospf passive".into());
            }
            t.push(if v == Vendor::Ruijie { format!("interface {}", apart(name)) } else { head });
            t.extend(p.into_iter().map(|l| format!(" {l}")));
            t.push("!".into());
            at = Some(t.len());
            continue;
        }
        match (&w[..], v) {
            (["ip", "route", a, m, rest @ ..], _) => {
                // These have no names for routes.
                let rest = rest.iter().position(|x| *x == "name").filter(|_| v != Vendor::Ruijie).map(|k| &rest[..k]).unwrap_or(rest);
                let to = if v == Vendor::Dell { net_of(a, m).map(|n| n.to_string()).unwrap_or_default() } else { format!("{a} {m}") };
                t.push(format!("ip route {to} {}", rest.join(" ")));
            }
            (["ip", "access-list", _, n], Vendor::Dell | Vendor::Zte) => {
                t.push(format!("{} {n}", if v == Vendor::Dell { "ip access-list" } else { "ipv4-access-list" }));
                t.extend(own.iter().map(|l| format!(" {} {}", if v == Vendor::Dell { "seq" } else { "rule" }, l.trim_start())));
            }
            (["router", "ospf", _], Vendor::Dell | Vendor::Zte) => {
                t.push(head);
                t.extend(own.iter().filter(|l| v == Vendor::Zte || !l.contains("passive-interface")).map(|l| {
                    let l = l.replace(" subnets", "");
                    if v == Vendor::Zte { l.replace("default-information originate", "notify default route") } else { l }
                }));
            }
            (["ipv6", "router", "ospf", n], Vendor::Dell) => {
                t.push(format!("router ospfv3 {n}"));
                t.extend(own.into_iter().filter(|l| !l.contains("passive-interface")));
            }
            (["router", "bgp", _], Vendor::Dell) => {
                t.push(head);
                t.extend(dell_bgp(&own));
            }
            (["router", "bgp", _], Vendor::Zte) => {
                t.push(head);
                t.extend(own.iter().map(|l| if l.starts_with(" network") { l.replace(" mask ", " ") } else { l.clone() }));
            }
            _ => {
                t.extend(head.split('\n').map(String::from));
                t.extend(own);
            }
        }
    }
    if v == Vendor::Zte {
        let mut all: Vec<String> = vec![];
        let mut hello: Vec<String> = vec![];
        if d.lldp == Some(false) {
            hello.push(" lldp disable".into());
        }
        for f in d.ifaces.iter().filter(|f| f.shy.tx || f.shy.rx) {
            hello.push(format!(" interface {}", f.name));
            hello.push(format!("  {}", if f.shy.tx && f.shy.rx { "lldp disable" } else if f.shy.tx { "lldp-tx disable" } else { "lldp-rx disable" }));
        }
        let mut gre: Vec<String> = vec![];
        for f in &d.ifaces {
            let Some(x) = &f.tunnel else { continue };
            use crate::tunnel::From;
            let from = match &x.from {
                Some(From::Ip(i)) => Some(*i),
                Some(From::Port(p)) => d.iface(p).and_then(|i| d.ifaces[i].ips.first()).map(|n| n.ip),
                None => None,
            };
            if from.is_some() || x.to.is_some() {
                gre.push(format!(" interface {}", f.name));
                gre.push("  tunnel mode ip".into());
                gre.extend(from.map(|i| format!("  tunnel source ipv4 {i}")));
                gre.extend(x.to.map(|i| format!("  tunnel destination ipv4 {i}")));
            }
        }
        let mut dhcp: Vec<String> = if d.dhcp_on { vec![" enable".into()] } else { vec![] };
        for f in d.ifaces.iter().filter(|f| f.serve || !f.relay.is_empty()) {
            dhcp.push(format!(" interface {}", f.name));
            if f.serve {
                dhcp.push("  mode server".into());
                if !d.pools.is_empty() {
                    dhcp.push("  policy 1".into());
                }
                continue;
            }
            dhcp.push("  mode relay".into());
            dhcp.extend(f.ips.first().map(|n| format!("  relay agent {}", n.ip)));
            dhcp.extend(d.relays.iter().find(|g| g.1.values().eq(f.relay.iter())).map(|g| format!("  relay server group {}", g.0)));
        }
        for (word, l) in [("lacp", lacp), ("switchvlan-configuration", sw), ("vrrp", vrrp), ("lldp", hello), ("gre-config", gre), ("dhcp", dhcp)] {
            if !l.is_empty() {
                all.push(word.into());
                all.extend(l);
                all.push("!".into());
            }
        }
        let at = at.unwrap_or(t.len());
        t.splice(at..at, all);
        if !tags.is_empty() {
            // The tag comes before the address.
            let first = t.iter().position(|l| l.starts_with("interface ")).unwrap_or(0);
            t.splice(first..first, ["vlan-configuration".to_string()].into_iter().chain(tags).chain(["!".to_string()]));
        }
        if !groups.is_empty() {
            t.extend(groups);
            t.push("!".into());
        }
    }
    t
}

/// BGP of Dell: each neighbour is a section, and so is what is said of IPv4.
fn dell_bgp(own: &[String]) -> Vec<String> {
    let (mut top, mut af, mut peers): (Vec<String>, Vec<String>, Vec<(String, Vec<String>, Vec<String>)>) = (vec![], vec![], vec![]);
    for l in own {
        let l = l.trim_start();
        let w: Vec<&str> = l.split(' ').collect();
        match &w[..] {
            ["bgp", "router-id", x] => top.push(format!(" router-id {x}")),
            ["maximum-paths", ..] => top.push(format!(" {l}")),
            ["timers", "bgp", k, h] => top.push(format!(" timers {k} {h}")),
            ["network", a, "mask", m] => af.extend(net_of(a, m).map(|n| format!("  network {n}"))),
            ["aggregate-address", a, m, rest @ ..] => af.extend(net_of(a, m).map(|n| format!("  aggregate-address {n} {}", rest.join(" ")).trim_end().to_string())),
            ["redistribute", ..] => af.push(format!("  {l}")),
            ["neighbor", ip, x @ ..] | ["no", "neighbor", ip, x @ ..] => {
                if peers.last().is_none_or(|p| p.0 != *ip) {
                    peers.push((ip.to_string(), vec![], vec![]));
                }
                let p = peers.last_mut().unwrap();
                match x {
                    ["activate"] => p.2.push(if w[0] == "no" { "no activate".into() } else { "activate".into() }),
                    ["prefix-list", n, way] => p.2.push(format!("distribute-list {n} {way}")),
                    ["next-hop-self"] | ["default-originate"] | ["soft-reconfiguration", ..] | ["route-map", ..] => p.2.push(x.join(" ")),
                    _ => p.1.push(x.join(" ")),
                }
            }
            _ => {}
        }
    }
    let mut t = top;
    if !af.is_empty() {
        t.push(" address-family ipv4 unicast".into());
        t.extend(af);
    }
    for (ip, a, b) in peers {
        t.push(format!(" neighbor {ip}"));
        let off = a.iter().any(|l| l == "shutdown");
        t.extend(a.into_iter().filter(|l| l != "shutdown").map(|l| format!("  {l}")));
        if !off {
            t.push("  no shutdown".into());
        }
        if !b.is_empty() {
            t.push("  address-family ipv4 unicast".into());
            t.extend(b.into_iter().map(|l| format!("   {l}")));
        }
    }
    t
}

/// What has no counterpart, and what is said another way.
pub(crate) fn convert(n: &mut Device, notes: &mut Vec<String>) {
    match n.vendor {
        Vendor::Dell => {
            // A VLAN and its interface are one thing.
            for x in n.vlans.keys().copied().collect::<Vec<_>>() {
                if n.kind.switches() && n.svi(x).is_none() {
                    n.ensure_iface(&Vendor::Dell.vlan_iface(x));
                }
            }
            if let Some(b) = n.bgp.as_mut().filter(|b| !b.groups.is_empty()) {
                notes.push("BGP: the groups were dissolved, every neighbour says all of it itself".into());
                b.groups.clear();
                b.peers.values_mut().for_each(|p| p.group = None);
            }
            if let Some(b) = n.bgp.as_mut().filter(|b| b.quiet) {
                b.quiet = false;
                b.peers.values_mut().for_each(|p| p.active = p.active.is_none_or(|a| !a).then_some(false));
            }
        }
        Vendor::Zte => {
            // Servers stand in groups with a number: the same servers, the same group.
            n.relays.clear();
            for f in &n.ifaces {
                if !f.relay.is_empty() && !n.relays.values().any(|g| g.values().eq(f.relay.iter())) {
                    n.relays.insert(n.relays.len() as u16 + 1, (1..).zip(f.relay.iter().copied()).collect());
                }
            }
        }
        _ => {}
    }
    if n.vendor.is_kin() {
        n.domain_lookup |= n.vendor != Vendor::Ruijie;
        if n.vendor != Vendor::Ruijie {
            n.routes.iter_mut().for_each(|r| r.name.clear());
        }
    }
}

// ---- from one text to another ----

struct Node {
    text: String,
    kids: Vec<Node>,
}

fn grow(lines: &[String]) -> Vec<Node> {
    let mut out: Vec<Node> = vec![];
    let mut greeting = false;
    let mut k = 0;
    while k < lines.len() {
        let l = &lines[k];
        k += 1;
        if greeting {
            out.last_mut().unwrap().text += &format!("\n{l}");
            greeting = !l.contains("^C");
        } else if l.starts_with("banner motd") {
            greeting = l.matches("^C").count() < 2;
            out.push(Node { text: l.clone(), kids: vec![] });
        } else if l.trim() != "!" && !l.trim().is_empty() {
            let end = lines[k..].iter().position(|x| !x.starts_with(' ')).map(|n| k + n).unwrap_or(lines.len());
            let below: Vec<String> = lines[k..end].iter().map(|x| x[1..].to_string()).collect();
            out.push(Node { text: l.clone(), kids: grow(&below) });
            k = end;
        }
    }
    out
}

/// The words without their value, where a new value takes the place of the old one.
fn stem(l: &str) -> String {
    let w: Vec<&str> = l.split(' ').collect();
    let first = |n: usize| w[..n.min(w.len())].join(" ");
    match &w[..] {
        ["version" | "net" | "is-type" | "area" | "system-id" | "variance", _] => first(1),
        ["isis", "metric", _] => first(2),
        ["maximum-paths", _] => first(1),
        ["maximum-paths", _, _] => first(2),
        ["redistribute", ..] if l.contains(" metric ") => l.split(" metric ").next().unwrap().into(),
        ["ip", "address", rest @ ..] if rest.last() != Some(&"secondary") => first(2),
        ["crypto", "ipsec", "transform-set", _, ..] | ["tunnel", "protection", ..] => first(4),
        ["encryption" | "hash" | "authentication" | "group", ..] => first(1),
        ["neighbor", _, "prefix-list" | "route-map", ..] => l.into(),
        ["neighbor", _, _, ..] => first(3),
        ["spanning-tree", "vlan", _, "priority", _] => first(4),
        ["spanning-tree", "mst", "0", "priority", _] => first(4),
        ["mst", what @ ("priority" | "path-cost"), ..] => format!("mst {what} instance 0"),
        ["vrrp", _, "priority", _] => first(3),
        ["mode", x] if *x != "gre-ipv4" => first(1),
        ["spanning-tree", "mode" | "priority" | "cost" | "port-priority", _] | ["switchport", "mode", _] | ["bgp", "router-id", _] | ["timers", "bgp", ..] | ["lldp", "mode", _] | ["tunnel", "source" | "destination" | "mode", ..] | ["banner", "motd", ..] => first(2),
        ["switchport", "access", "vlan", _] | ["ip", "ospf", "cost" | "priority", _] | ["ipv6", "ospf", "cost", _] => first(3),
        ["switchport", "trunk", "native", "vlan", _] => first(4),
        ["switchport", "trunk", "allowed", "vlan", _] if l.starts_with("switchport trunk allowed") => l.into(),
        ["description" | "hostname" | "name" | "vlan-name" | "router-id" | "default-router" | "dns-server" | "speed" | "duplex" | "priority" | "password" | "remote-as" | "ebgp-multihop" | "update-source" | "weight" | "timers", ..] => first(1),
        ["aggregate-address", ..] => l.trim_end_matches(" summary-only").into(),
        ["port-group" | "channel-group", ..] => first(1),
        ["default-information", ..] => first(2),
        ["notify", ..] => first(3),
        ["set", "ip", "next-hop", ..] | ["set", "as-path", "prepend", ..] => first(3),
        ["set", _, ..] => first(2),
        ["match", ..] => l.into(),
        ["smartgroup", _, ..] => first(2),
        _ => l.into(),
    }
}

fn take(v: Vendor, l: &str) -> String {
    let w: Vec<&str> = l.split(' ').collect();
    match &w[..] {
        ["no", "switchport", "access", "vlan"] | ["switchport", "access", "vlan", _] if v == Vendor::Dell => "switchport access vlan 1".into(),
        ["no", rest @ ..] => rest.join(" "),
        ["switch", "attribute", "disable"] => "switch attribute enable".into(),
        ["enable"] => "disable".into(),
        [what, "disable"] => format!("{what} enable"),
        ["edged-port", "enable"] => "edged-port disable".into(),
        [n, ..] if n.parse::<u32>().is_ok() => format!("no {n}"),
        ["seq" | "rule", n, ..] => format!("no {} {n}", w[0]),
        ["neighbor", x, "remote-as", _] => format!("no neighbor {x}"),
        // The whole list of a trunk at Ruijie, as at Cisco; elsewhere VLANs come and go.
        ["switchport", "trunk", "allowed", "vlan", ..] if v == Vendor::Ruijie => "no switchport trunk allowed vlan".into(),
        ["redistribute", x, "subnets"] => format!("no redistribute {x}"),
        ["redistribute", .., "subnets"] => format!("no {}", l.trim_end_matches(" subnets")),
        ["ip", "prefix-list", n, "seq", k, ..] => format!("no ip prefix-list {n} seq {k}"),
        ["ip", "route", ..] => format!("no {}", l.split(" name ").next().unwrap_or(l)),
        ["ip", "address", _, _] if v != Vendor::Dell => format!("no {l}"),
        ["ip", "address", _] => format!("no {l}"),
        _ => format!("no {}", stem(l)),
    }
}

/// Sections that are there from the start: only their lines come and go.
fn stays(v: Vendor, h: &str, deep: bool) -> bool {
    let w: Vec<&str> = h.split(' ').collect();
    match &w[..] {
        ["switchvlan-configuration" | "spantree" | "lacp" | "vrrp" | "vlan-configuration" | "lldp" | "dhcp" | "gre-config"] | ["address-family", ..] => true,
        ["interface", n, ..] => deep || !["vlan", "loopback", "port-channel", "aggregateport", "smartgroup", "tunnel", "gre_tunnel"].iter().any(|x| n.to_lowercase().starts_with(x)) && !h.contains('.') || h.to_lowercase().replace(' ', "") == format!("interface{}", v.vlan_iface(1).to_lowercase()),
        _ => false,
    }
}

fn opens(v: Vendor, h: &str, deep: bool) -> bool {
    let w = h.split(' ').next().unwrap_or("");
    stays(v, h, deep) || matches!(w, "interface" | "router" | "vlan" | "ipv4-access-list" | "ipv6-access-list" | "vrrp-group") || w == "route-map" && !deep || h.starts_with("ip access-list") || h.starts_with("ipv6 access-list") || h.starts_with("crypto isakmp policy") || h.starts_with("crypto ipsec ") || h.starts_with("ip dhcp pool") || h.starts_with("ip pool ") || h.starts_with("ip dhcp policy ") || h.starts_with("ip dhcp relay server group ") || h == "ip dhcp server" || h.starts_with("ipv6 router")
        || v == Vendor::Dell && deep && (w == "pool" || h.starts_with("neighbor "))
}

fn walk(v: Vendor, old: &[Node], new: &[Node], deep: bool, t: &mut Vec<String>) {
    let mut away: Vec<String> = vec![];
    let gone: Vec<&Node> = old.iter().rev().filter(|o| !new.iter().any(|n| n.text == o.text)).collect();
    // A neighbour that goes takes its lines along.
    let lost: Vec<String> = gone.iter().filter_map(|o| o.text.strip_prefix("neighbor ")?.split_once(" remote-as").map(|x| x.0.to_string())).filter(|ip| !new.iter().any(|n| n.text.starts_with(&format!("neighbor {ip} ")))).collect();
    for o in gone {
        if stays(v, &o.text, deep) {
            let mut inner = vec![];
            walk(v, &o.kids, &[], true, &mut inner);
            if !inner.is_empty() {
                t.push(o.text.clone());
                t.extend(inner);
                t.push("exit".into());
            }
            continue;
        }
        let s = stem(&o.text);
        let numbered = o.text.starts_with(|c: char| c.is_ascii_digit()) || o.text.starts_with("seq ") || o.text.starts_with("rule ");
        if !numbered && s != o.text && new.iter().any(|n| stem(&n.text) == s) || lost.iter().any(|ip| o.text.starts_with(&format!("neighbor {ip} ")) && !o.text.contains(" remote-as ") || o.text.starts_with(&format!("no neighbor {ip} "))) {
            continue;
        }
        away.push(take(v, &o.text));
    }
    if !deep {
        // An interface goes before its VLAN, a list after everything that uses it.
        let late = |l: &String| if l.starts_with("no vlan") || l.starts_with("no ip access-list") || l.starts_with("no ipv6 access-list") || l.starts_with("no ipv4-access-list") || l.starts_with("no ipv6-access-list") || l.starts_with("no route-map") || l.starts_with("no crypto") || l.starts_with("no ip prefix-list") { 1 } else { 0 };
        away.sort_by_key(late);
    }
    let (now, later): (Vec<String>, Vec<String>) = if deep { (away, vec![]) } else { away.into_iter().partition(|l| !(l.starts_with("no ip access-list") || l.starts_with("no ipv6 access-list") || l.starts_with("no ipv4-access-list") || l.starts_with("no ipv6-access-list") || l.starts_with("no route-map") || l.starts_with("no crypto") || l.starts_with("no ip prefix-list"))) };
    t.extend(now);
    for n in new {
        let was = old.iter().find(|o| o.text == n.text);
        let mut inner = vec![];
        walk(v, was.map(|o| &o.kids[..]).unwrap_or(&[]), &n.kids, true, &mut inner);
        if was.is_some() && inner.is_empty() {
            continue;
        }
        t.extend(n.text.split('\n').map(String::from));
        t.extend(inner);
        if opens(v, &n.text, deep) {
            t.push("exit".into());
        }
    }
    t.extend(later);
}

/// What one types to get from one configuration to another.
pub(crate) fn between(v: Vendor, old: &[String], new: &[String]) -> Vec<String> {
    let mut t = vec![];
    walk(v, &grow(old), &grow(new), false, &mut t);
    if t.is_empty() {
        return t;
    }
    // An interface that is gone has no lines in the other sections any more.
    let gone: Vec<String> = t.iter().filter_map(|l| l.strip_prefix("no interface ")).map(|x| format!("interface {x}")).collect();
    // And one that becomes a routed port forgets its VLANs by itself.
    let routed: Vec<String> = (0..t.len()).filter(|&k| t[k] == "switch attribute disable").filter_map(|k| t[..k].iter().rev().find(|l| l.starts_with("interface ")).cloned()).collect();
    let (mut skip, mut vlans) = (false, false);
    t.retain(|l| {
        vlans |= l == "switchvlan-configuration";
        vlans &= !matches!(l.as_str(), "lacp" | "vrrp" | "lldp" | "gre-config" | "dhcp");
        if gone.contains(l) || vlans && routed.contains(l) {
            skip = true;
            return false;
        }
        let keep = !skip;
        skip &= l != "exit";
        keep
    });
    let mut all: Vec<String> = if v.direct() { vec![] } else { vec!["enable".into()] };
    all.push("configure terminal".into());
    all.extend(t);
    if all.last().is_some_and(|l| l == "exit") {
        all.pop();
    }
    all.push("end".into());
    all
}

// ---- commands ----

impl Lab {
    /// A line inside a section of a relative: the same work as at Cisco, at the place the section stands for.
    pub(crate) fn kin_inside(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Option<Reply> {
        let At::Kin(c, names) = s.at.clone() else { return None };
        if matches!(id, "up" | "end" | "do" | "nothing" | "kn-in" | "kn-peer-af" | "kn-server" | "kn-no-server") {
            return None;
        }
        let back = s.at.clone();
        let mut args = a.to_vec();
        s.at = if matches!(c, 'N' | 'n') {
            args.insert(0, names[1].clone());
            At::Bgp(names[0].parse().unwrap_or(0))
        } else if names.is_empty() {
            At::Config
        } else {
            At::If(names.clone())
        };
        let ip: Option<Ip> = names.get(1).and_then(|x| x.parse().ok());
        let known = |l: &Lab| ip.is_none_or(|ip| l.devices[d].bgp.as_ref().is_some_and(|b| b.peers.contains_key(&ip)));
        let had = known(self);
        let r = if c.eq_ignore_ascii_case(&'n') && !had && id != "bg-peer" {
            Reply { out: "% Say first to which AS the neighbour belongs: remote-as".into(), error: Some("rejected"), closed: false }
        } else {
            self.ios_run(d, s, id, &args)
        };
        if id == "bg-peer" && !had && r.error.is_none() {
            // A new neighbour is off until it is told to start.
            if let (Some(ip), Some(b)) = (ip, self.devices[d].bgp.as_mut()) {
                b.peers.entry(ip).and_modify(|p| p.off = true);
            }
        }
        if !matches!(s.at, At::Vlan(_)) {
            s.at = back;
        }
        Some(r)
    }

    pub(crate) fn kin_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let num = |i: usize| a[i].parse::<u16>().unwrap_or(1);
        let ports = |l: &Lab, s: &Session| -> Vec<usize> { if let At::If(n) = &s.at { n.iter().filter_map(|n| l.devices[d].iface(n)).collect() } else { vec![] } };
        match id {
            "kn-S" | "kn-Q" | "kn-A" | "kn-H" | "kn-J" | "kn-W" | "kn-1" | "kn-3" => s.at = At::Kin(id.chars().last().unwrap(), vec![]),
            // Which pool comes first; netzy takes the one that fits the interface.
            "kn-policy" => s.at = At::Pool(String::new()),
            "kn-5" => {
                self.devices[d].relays.entry(num(0)).or_default();
                s.at = At::Kin('5', vec![a[0].clone()]);
            }
            "kn-no-group" => {
                let dev = &mut self.devices[d];
                if let Some(l) = dev.relays.remove(&num(0)) {
                    let l: Vec<Ip> = l.into_values().collect();
                    dev.ifaces.iter_mut().filter(|f| f.relay == l).for_each(|f| f.relay.clear());
                }
            }
            "kn-server" | "kn-no-server" => {
                let At::Kin(_, g) = &s.at else { return Reply::default() };
                let dev = &mut self.devices[d];
                let l = dev.relays.entry(g[0].parse().unwrap_or(1)).or_default();
                let old: Vec<Ip> = l.values().copied().collect();
                if id == "kn-server" {
                    l.insert(num(0), a[1].parse().unwrap_or(Ip::UNSPECIFIED));
                } else {
                    l.remove(&num(0));
                }
                // Whoever asks this group asks the new servers.
                let new: Vec<Ip> = l.values().copied().collect();
                dev.ifaces.iter_mut().filter(|f| !old.is_empty() && f.relay == old).for_each(|f| f.relay = new.clone());
            }
            "kn-relay" => {
                let Some(l) = self.devices[d].relays.get(&num(0)).map(|l| l.values().copied().collect::<Vec<Ip>>()) else {
                    return Reply { out: format!("% There is no group {}: ip dhcp relay server group {}", a[0], a[0]), error: Some("rejected"), closed: false };
                };
                for i in ports(self, s) {
                    let f = &mut self.devices[d].ifaces[i];
                    (f.relay, f.serve) = (l.clone(), false);
                }
            }
            "kn-no-relay" | "kn-no-mode" => {
                for i in ports(self, s) {
                    let f = &mut self.devices[d].ifaces[i];
                    f.relay.clear();
                    f.serve &= id == "kn-no-relay";
                }
            }
            "kn-in" => {
                if let At::Kin(c, _) = &s.at {
                    let c = match c { '1' => '2', '3' => '4', c => c.to_ascii_lowercase() };
                    if c == 'j' {
                        self.devices[d].ensure_iface(&a[0]);
                    } else if self.devices[d].iface(&a[0]).is_none() {
                        return Reply { out: format!("% {} does not exist: create it first with interface {}", a[0], a[0]), error: Some("rejected"), closed: false };
                    }
                    s.at = At::Kin(c, vec![a[0].clone()]);
                }
            }
            "kn-peer" => {
                if let At::Bgp(n) = &s.at {
                    s.at = At::Kin('N', vec![n.to_string(), a[0].clone()]);
                    s.path.clear();
                }
            }
            "kn-peer-af" => {
                if let At::Kin(_, n) = &s.at {
                    s.at = At::Kin('n', n.clone());
                }
            }
            "kn-pvid" => {
                if let (At::Vlan(v), Some(i)) = (&s.at, self.devices[d].iface(&a[0])) {
                    let f = &mut self.devices[d].ifaces[i];
                    (f.mode, f.access) = (Mode::Access, v[0]);
                }
            }
            "kn-mst" | "kn-cost" | "kn-prio" => return self.proto_run(d, s, match id { "kn-mst" => "p-stp-prio", "kn-cost" => "p-stp-cost", _ => "p-port-prio" }, &a[..1]),
            "kn-net" | "kn-no-net" => {
                let b = [a[0].clone(), a[1].clone()];
                return self.bgp_run(d, s, if id == "kn-net" { "bg-net" } else { "bg-no-net" }, &b);
            }
            "kn-acl-in" | "kn-acl-out" | "kn-no-acl-in" | "kn-no-acl-out" => {
                let mut inner = Session { at: At::If(vec![a[0].clone()]), ..Default::default() };
                let what = match id {
                    "kn-acl-in" => "acl-in",
                    "kn-acl-out" => "acl-out",
                    "kn-no-acl-in" => "acl-no-in",
                    _ => "acl-no-out",
                };
                return self.acl_run(d, &mut inner, what, &a[1..]);
            }
            _ => {
                for i in ports(self, s) {
                    let dev = &mut self.devices[d];
                    let kind = dev.ifaces[i].kind;
                    if let PortKind::Svi(v) = kind {
                        match id {
                            "kn-vname" => drop(dev.vlans.insert(v, a[0].clone())),
                            "kn-no-vname" => drop(dev.vlans.insert(v, vlan_name(v))),
                            _ => {}
                        }
                        continue;
                    }
                    let f = &mut dev.ifaces[i];
                    match id {
                        "kn-dl-trunk" | "kn-zt-trunk" if f.mode != Mode::Trunk => {
                            if id == "kn-dl-trunk" {
                                f.native = f.access;
                            }
                            (f.mode, f.allowed) = (Mode::Trunk, Vlans::none());
                            f.allowed.set(if id == "kn-dl-trunk" { f.native } else { 1 }, true);
                        }
                        "kn-dl-access" | "kn-dl-no-access" => {
                            let v = if id == "kn-dl-access" { num(0) } else { 1 };
                            if f.mode == Mode::Trunk {
                                f.allowed.set(f.native, false);
                                f.allowed.set(v, id == "kn-dl-access");
                                f.native = v;
                            }
                            f.access = v;
                            if v != 1 && !dev.vlans.contains_key(&v) {
                                dev.vlans.insert(v, vlan_name(v));
                                dev.ensure_iface(&Vendor::Dell.vlan_iface(v));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Reply::default()
    }

    // ---- tables ----

    pub(crate) fn kin_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let rule = |n: usize| "-".repeat(n);
        let mut t: Vec<String> = vec![];
        let updown = |b: bool| if b { "up" } else { "down" };
        match id {
            "kr-lag" => {
                t.extend(["AggregatePort MaxPorts SwitchPort Mode   Load balance                 Ports".into(), "------------- -------- ---------- ------ ---------------------------- -----------------------------------".into()]);
                for f in &dev.ifaces {
                    let PortKind::Lag(n) = f.kind else { continue };
                    let ports: Vec<String> = dev.lag_members(n).into_iter().map(|i| apart(&dev.ifaces[i].name).replace("GigabitEthernet", "Gi")).collect();
                    t.push(format!("{:<13} {:<8} {:<10} {:<6} {:<28} {}", format!("Ag{n}"), 8, if f.mode == Mode::Routed { "Disabled" } else { "Enabled" }, if f.mode == Mode::Trunk { "TRUNK" } else { "ACCESS" }, "src-dst-mac", ports.join(",")));
                }
            }
            "kr-near" | "kd-near" | "kz-near" => {
                let Some(o) = &dev.ospf else { return Reply::default() };
                let st = self.ospf();
                let near = st.neighbors.get(&d).cloned().unwrap_or_default();
                let full = near.iter().filter(|n| n.state.to_string().to_uppercase().starts_with("FULL") || self.state_word(&st, d, n).to_uppercase().starts_with("FULL")).count();
                match dev.vendor {
                    Vendor::Ruijie => t.extend([format!("OSPF process {}, {} Neighbors, {full} is Full:", o.process, near.len()), "Neighbor ID     Pri   State                BFD State  Dead Time   Address         Interface".into()]),
                    Vendor::Dell => t.extend(["Neighbor ID      Pri   State             Dead Time   Address           Interface".into(), rule(84)]),
                    _ => t.extend([format!("OSPF Router with ID ({}) (Process ID {})", st.ids.get(&d).map(|x| x.to_string()).unwrap_or_default(), o.process), "Neighbor ID     Pri State          Dead Time     Address         Interface".into()]),
                }
                for n in &near {
                    let pri = self.devices[n.dev].ifaces.iter().find(|f| f.ips.first().is_some_and(|x| x.ip == n.ip)).and_then(|f| f.ospf_prio).unwrap_or(1);
                    let state = format!("{}/{}", self.state_word(&st, d, n), n.state);
                    let on = &dev.ifaces[n.iface].name;
                    t.push(match dev.vendor {
                        Vendor::Ruijie => format!("{:<15} {pri:<5} {state:<20} {:<10} {:<11} {:<15} {}", n.id.to_string(), "-", "00:00:36", n.ip.to_string(), apart(on)),
                        Vendor::Dell => format!("{:<16} {pri:<5} {state:<17} {:<11} {:<17} {on}", n.id.to_string(), "00:00:36", n.ip.to_string()),
                        _ => format!("{:<15} {pri:<3} {state:<14} {:<13} {:<15} {on}", n.id.to_string(), "00:00:36", n.ip.to_string()),
                    });
                }
                t.extend(self.hints(&st, d));
            }
            "kd-status" => {
                t.extend([rule(100), "Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans".into(), rule(100)]);
                for i in 0..dev.ports {
                    let f = &dev.ifaces[i];
                    let on = self.up(d, i);
                    let trunk = f.mode == Mode::Trunk;
                    let (mode, vlan) = if dev.is_switchport(i) { (if trunk { "T" } else { "A" }, self.untagged_vlan(d, i).to_string()) } else { ("-", "-".into()) };
                    let mut more = f.allowed.clone();
                    more.set(f.native, false);
                    t.push(format!("{:<16}{:<16}{:<9}{:<9}{:<9}{mode:<5}{vlan:<5}{}", f.name.replace("ethernet", "Eth "), f.desc.chars().take(15).collect::<String>(), updown(on), if on { "1000M" } else { "0" }, if on { "full" } else { "auto" }, if trunk && more != Vlans::none() { more.to_string() } else { String::new() }));
                }
            }
            "kd-brief" => {
                t.extend(["Interface Name            IP-Address          OK       Method       Status     Protocol".into(), rule(89).replace('-', "=")]);
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    t.push(format!("{:<26}{:<20}{:<9}{:<13}{:<11}{}", f.name, f.ips.first().map(|n| n.to_string()).unwrap_or("unassigned".into()), if f.ips.is_empty() { "NO" } else { "YES" }, if f.ips.is_empty() { "unset" } else { "manual" }, updown(!f.shutdown), updown(self.up(d, i))));
                }
            }
            "kd-arp" => {
                t.extend(["Address        Hardware address    Interface                     Egress Interface".into(), rule(84)]);
                for (ip, l) in &dev.arp {
                    let on = &dev.ifaces[l.iface];
                    let port = match on.kind {
                        PortKind::Svi(v) => dev.macs.get(&(v, l.mac)).map(|x| dev.ifaces[x.iface].name.clone()).unwrap_or_default(),
                        _ => on.name.clone(),
                    };
                    t.push(format!("{:<15}{:<20}{:<30}{port}", ip.to_string(), l.mac.to_string(), on.name));
                }
            }
            "kd-vlan" => {
                t.extend(["Codes: * - Default VLAN, M - Management VLAN, R - Remote Port Mirroring VLANs,".into(), "       @ - Attached to Virtual Network".into(), "Q: A - Access (Untagged), T - Tagged".into(), "    NUM    Status    Description                     Q Ports".into()]);
                for (v, name) in dev.vlans.iter().filter(|(v, _)| a.first().is_none_or(|x| *x == v.to_string())) {
                    let list = |tagged: bool| -> Vec<String> {
                        (0..dev.ports).filter(|&i| dev.is_switchport(i) && self.carries(d, i, *v) && (self.untagged_vlan(d, i) != *v) == tagged).map(|i| dev.ifaces[i].name.trim_start_matches("ethernet").to_string()).collect()
                    };
                    let on = (0..dev.ports).any(|i| dev.is_switchport(i) && self.up(d, i) && self.carries(d, i, *v));
                    let mut head = format!("{:<4}{v:<7}{:<10}{:<32}", if *v == 1 { "*" } else { "" }, if on { "Active" } else { "Inactive" }, if *name == vlan_name(*v) { "" } else { name });
                    for (q, l) in [("A", list(false)), ("T", list(true))] {
                        if !l.is_empty() {
                            t.push(format!("{head}{q} Eth{}", l.join(",")));
                            head = " ".repeat(53);
                        }
                    }
                    if !head.trim().is_empty() {
                        t.push(head.trim_end().into());
                    }
                }
            }
            "kd-mac" => {
                t.push("VlanId   Mac Address         Type        Interface".into());
                t.extend(dev.macs.iter().filter(|(_, l)| self.now - l.at < MAC_AGE && self.up(d, l.iface)).map(|((v, m), l)| format!("{v:<9}{:<20}{:<12}{}", m.to_string(), "dynamic", dev.ifaces[l.iface].name)));
            }
            "kd-lldp" => {
                t.extend(["Loc PortID          Rem Host Name        Rem Port Id                 Rem Chassis Id".into(), rule(88)]);
                t.extend(self.neighbours(d).into_iter().map(|(i, p, q)| format!("{:<20}{:<21}{:<28}{}", dev.ifaces[i].name, self.devices[p].hostname, self.devices[p].ifaces[q].name, self.devices[p].base_mac())));
                t.extend(self.silent(d));
            }
            "kd-route" => {
                t.extend(["Codes: C - connected\n       S - static\n       B - BGP, IN - internal BGP, EX - external BGP\n       O - OSPF, IA - OSPF inter area, N1 - OSPF NSSA external type 1,\n       N2 - OSPF NSSA external type 2, E1 - OSPF external type 1,\n       E2 - OSPF external type 2, * - candidate default,\n       + - summary route, > - non-active route".to_string()]);
                let all = self.table(d);
                let last = all.iter().find(|r| r.net.len == 0).and_then(|r| r.via);
                t.push(last.map(|v| format!("Gateway of last resort is {v} to network 0.0.0.0")).unwrap_or("Gateway of last resort is not set".into()));
                t.extend(["  Destination                 Gateway                                        Dist/Metric       Last Change".into(), rule(106)]);
                for r in all.iter().filter(|r| r.code != 'L') {
                    let out = r.hop.map(|h| dev.ifaces[h.0].name.clone()).unwrap_or("null0".into());
                    let own = dev.ifaces.iter().filter(|f| f.name == out).flat_map(|f| f.ips.iter()).find(|n| r.net.contains(n.ip)).map(|n| n.ip);
                    let via = r.via.or(r.hop.and_then(|h| h.1)).or(own).map(|v| format!("via {v}")).unwrap_or("Direct".into());
                    let sub = if r.sub.is_empty() { r.code.to_string() } else { format!("{} {}", r.code, r.sub) };
                    t.push(format!("  {:<6}{:<22}{:<22}{out:<25}{:<18}-", sub, r.net.to_string(), via, format!("{}/{}", r.distance, r.metric)));
                }
            }
            "kz-vlan" => {
                t.push("VLAN     Name              PvidPorts             UntagPorts            TagPorts\n--------------------------------------------------------------------------------".into());
                for (v, name) in dev.vlans.iter().filter(|(v, _)| a.first().is_none_or(|x| *x == v.to_string())) {
                    let list = |keep: &dyn Fn(usize) -> bool| (0..dev.ports).filter(|&i| dev.is_switchport(i) && dev.ifaces[i].bundle.is_none() && keep(i)).map(|i| dev.ifaces[i].name.clone()).collect::<Vec<_>>();
                    let own = |i: usize| self.untagged_vlan(d, i) == *v;
                    let columns = [list(&own), vec![], list(&|i| dev.ifaces[i].mode == Mode::Trunk && !own(i) && self.carries(d, i, *v))];
                    let name = if *name == vlan_name(*v) { format!("vlan{v:04}") } else { name.clone() };
                    for k in 0..columns.iter().map(|c| c.len()).max().unwrap_or(0).max(1) {
                        let x = |c: usize| columns[c].get(k).cloned().unwrap_or_default();
                        t.push(format!("{:<9}{:<18}{:<22}{:<22}{}", if k == 0 { v.to_string() } else { String::new() }, if k == 0 { &name } else { "" }, x(0), x(1), x(2)).trim_end().into());
                    }
                }
            }
            "kz-lldp" => {
                t.extend(["Capability Codes: P - Repeater, B - Bridge, W - WLAN Access Point, R - Router".into(), "Local-Port       Chassis-ID         Holdtime Capability Platform             Peer-Port".into(), rule(98)]);
                t.extend(self.neighbours(d).into_iter().map(|(i, p, q)| {
                    let x = &self.devices[p];
                    format!("{:<17}{:<19}{:<9}{:<11}{:<21}{}", dev.ifaces[i].name, x.base_mac().to_string(), 120, match x.kind { Kind::Router => "R", Kind::L3Switch => "B R", _ => "B" }, x.hostname, x.ifaces[q].name)
                }));
                t.extend(self.silent(d));
            }
            "kz-stp" => {
                let tree = self.tree(1);
                let Some(&(root, cost, _)) = tree.root.get(&d) else {
                    return Reply { out: "Spanning tree is disabled: spantree, enable".into(), ..Default::default() };
                };
                t.push(format!("MST00\n Spanning tree enabled protocol {}", if dev.stp.mode == "stp" { "SSTP" } else { dev.stp.mode }.to_uppercase()));
                t.push(format!("  Root ID:    Priority  {}; Address  {}\n              Hello-Time 2 sec; Max-Age 20 sec; Forward-Delay 15 sec", self.devices[root].stp.prio(1), self.devices[root].base_mac()));
                t.push(format!("  BridgeID:   Priority  {}; Address  {}; RootPathCost {cost}\n", dev.stp.prio(1), dev.base_mac()));
                t.extend(["Interface       Prio.Nbr  Cost       State      Role        Type  Bound".into(), rule(70)]);
                for i in 0..dev.ifaces.len() {
                    let Some(r) = tree.role.get(&(d, i)) else { continue };
                    let (role, state) = match r {
                        crate::proto::Role::Root => ("Root", "Forward"),
                        crate::proto::Role::Designated => ("Designated", "Forward"),
                        crate::proto::Role::Alternate => ("Alternate", "Discard"),
                    };
                    let (a, b) = self.port_id(d, i);
                    t.push(format!("{:<16}{:<10}{:<11}{state:<11}{role:<12}{:<6}MSTP", dev.ifaces[i].name, format!("{a}.{b}"), crate::proto::stp_cost(dev, i), "P2P"));
                }
            }
            "kz-lacp" => {
                let n: u16 = a[0].parse().unwrap_or(0);
                if dev.lag(n).is_none() {
                    return Reply { out: format!("% smartgroup{n} does not exist"), error: Some("rejected"), closed: false };
                }
                t.push(format!("Smartgroup:{n}\nFlags:  * - Port is Active member Port\n        S - Port is requested in Slow LACPDUs  F - Port is requested in Fast LACPDUs\n        A - Port is in Active mode             P - Port is in Passive mode"));
                t.extend(["Actor            Agg      LACPDUs   Port   Oper   Port   RX         Mux".into(), "Port[Flags]      State    Interval  Pri    Key    State  Machine    Machine".into(), rule(76)]);
                let m = self.members();
                for i in dev.lag_members(n) {
                    let x = m.get(&(d, i)).cloned().unwrap_or_default();
                    t.push(format!("{:<17}{:<9}{:<10}{:<7}{:<7}{:<7}{:<11}{}", format!("{}[{}SA]", dev.ifaces[i].name, if x.works { "*" } else { "" }), if x.works { "ACTIVE" } else { "INACTIVE" }, 30, 32768, format!("0x{n:x}"), if x.works { "0x3d" } else { "0x45" }, if x.works { "CURRENT" } else { "DEFAULTED" }, if x.works { "COLL&DIST" } else { "DETACHED" }));
                    t.extend(x.why.map(|w| format!("% netzy: {}: {w}", dev.ifaces[i].name)));
                }
            }
            "kz-brief" => {
                t.push("Interface                      Portattribute  Mode   BW(Mbits) Admin Phy   Prot  Description".into());
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    let on = updown(self.up(d, i));
                    t.push(format!("{:<31}{:<15}{:<7}{:<10}{:<6}{on:<6}{on:<6}{}", f.name, if f.kind == PortKind::Physical { "electric" } else { "N/A" }, if f.kind == PortKind::Physical { "Duplex" } else { "N/A" }, 1000, updown(!f.shutdown), f.desc));
                }
            }
            "kz-ip" => {
                t.push("Interface                       IP-Address      Mask            Admin Phy  Prot".into());
                for i in dev.ordered().into_iter().filter(|&i| !dev.is_switchport(i)) {
                    let f = &dev.ifaces[i];
                    let on = updown(self.up(d, i));
                    let (ip, mask) = f.ips.first().map(|n| (n.ip.to_string(), n.mask().to_string())).unwrap_or(("unassigned".into(), "unassigned".into()));
                    t.push(format!("{:<32}{ip:<16}{mask:<16}{:<6}{on:<5}{on}", f.name, updown(!f.shutdown)));
                }
            }
            "kz-route" | "kz-route-s" | "kz-route-o" | "kz-route-b" | "kz-route-r" | "kz-route-i" => {
                t.extend(["IPv4 Routing Table:".into(), "Status codes: *valid, >best, M: Master, S: Slave".into(), "    Dest                 Gw              Interface          Owner    Pri Metric".into()]);
                for r in self.table(d) {
                    let owner = match (r.code, r.sub) {
                        ('C', _) => "Direct",
                        ('L', _) => "Address",
                        ('S', _) => "Static",
                        ('O', _) => "OSPF",
                        ('B', _) => "BGP",
                        ('R', _) => "RIP",
                        ('i', "L1") => "ISIS-L1",
                        ('i', _) => "ISIS-L2",
                        _ => "Other",
                    };
                    let only = match id {
                        "kz-route-s" => owner == "Static",
                        "kz-route-o" => owner == "OSPF",
                        "kz-route-b" => owner == "BGP",
                        "kz-route-r" => owner == "RIP",
                        "kz-route-i" => owner.starts_with("ISIS"),
                        _ => a.first().and_then(|x| x.parse::<Ip>().ok()).is_none_or(|ip| r.net.contains(ip)),
                    };
                    if !only {
                        continue;
                    }
                    let out = r.hop.map(|h| dev.ifaces[h.0].name.clone()).unwrap_or("null1".into());
                    let own = dev.ifaces.iter().filter(|f| f.name == out).flat_map(|f| f.ips.iter()).find(|n| r.net.contains(n.ip)).map(|n| n.ip);
                    let via = r.via.or(r.hop.and_then(|h| h.1)).or(own).map(|v| v.to_string()).unwrap_or("-".into());
                    t.push(format!("*>  {:<21}{via:<16}{out:<19}{owner:<9}{:<4}{}", r.net.to_string(), r.distance, r.metric));
                }
            }
            _ => return Reply { out: crate::ios::NOT_YET.into(), error: Some("unsupported"), closed: false },
        }
        Reply { out: t.join("\n"), ..Default::default() }
    }
}
