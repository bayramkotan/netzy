//! Juniper Junos and Nokia SR Linux: the configuration is a tree of statements. Changes are made to a draft,
//! and nothing happens until it is committed. The device (`Device`) is worked out anew from the text each time.
use crate::grammar::*;
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}

// In these two tables `modes` is not a mode: it is how many words at the end are the value of a statement
// that exists once. Empty: the statement can be there several times.
static JUNOS: &[Cmd] = crate::commands! {
    "1" "" "system host-name WORD" "host"
    "1" "" "system login message LINE" "banner"
    "1" "" "system root-authentication encrypted-password LINE" "-"
    "" "" "system services ssh" "-"
    "" "" "system services netconf ssh" "-"
    "" "" "interfaces IFACE" "port"
    "1" "" "interfaces IFACE description LINE" "desc"
    "" "" "interfaces IFACE disable" "off"
    "" "" "interfaces IFACE vlan-tagging" "tagging"
    "1" "" "interfaces IFACE ether-options 802.3ad WORD" "k-in"
    "1" "" "interfaces IFACE gigether-options 802.3ad WORD" "k-in"
    "1" "" "interfaces IFACE aggregated-ether-options lacp active" "k-active"
    "1" "" "interfaces IFACE aggregated-ether-options lacp passive" "k-passive"
    "1" "" "interfaces IFACE aggregated-ether-options lacp periodic fast" "-"
    "1" "" "interfaces IFACE aggregated-ether-options lacp periodic slow" "-"
    "1" "" "interfaces IFACE aggregated-ether-options minimum-links <1-64>" "-"
    "1" "" "chassis aggregated-devices ethernet device-count <1-512>" "-"
    "" "" "interfaces IFACE flexible-vlan-tagging" "tagging"
    "1" "sl" "interfaces IFACE native-vlan-id <1-4094>" "native"
    "" "" "interfaces IFACE unit <0-16385>" "unit"
    "1" "" "interfaces IFACE unit <0-16385> description LINE" "u-desc"
    "" "" "interfaces IFACE unit <0-16385> disable" "u-off"
    "1" "" "interfaces IFACE unit <0-16385> vlan-id <1-4094>" "u-vlan"
    "1" "rl" "interfaces IFACE unit <0-16385> tunnel source A.B.C.D" "u-from"
    "1" "rl" "interfaces IFACE unit <0-16385> tunnel destination A.B.C.D" "u-to"
    "" "" "interfaces IFACE unit <0-16385> family inet" "unit"
    "" "" "interfaces IFACE unit <0-16385> family inet address PREFIX" "u-addr"
    "" "" "interfaces IFACE unit <0-16385> family inet6" "unit"
    "" "" "interfaces IFACE unit <0-16385> family inet6 address X:X::X/N" "u-six"
    "" "" "routing-options rib inet6.0 static route X:X::X/N next-hop X:X::X" "s6-via"
    "" "" "routing-options rib inet6.0 static route X:X::X/N next-hop IFACE" "s6-out"
    "" "" "routing-options rib inet6.0 static route X:X::X/N discard" "s6-null"
    "1" "" "routing-options rib inet6.0 static route X:X::X/N preference <0-255>" "s6-pref"
    "" "" "routing-options rib inet6.0 static route X:X::X/N qualified-next-hop X:X::X" "s6-via"
    "1" "" "routing-options rib inet6.0 static route X:X::X/N qualified-next-hop X:X::X interface IFACE" "s6-at"
    "1" "" "routing-options rib inet6.0 static route X:X::X/N qualified-next-hop X:X::X preference <0-255>" "s6-qpref"
    "" "rl" "protocols router-advertisement interface WORD" "-"
    "" "rl" "protocols router-advertisement interface WORD prefix X:X::X/N" "o6-tell"
    "" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255>" "g-on"
    "1" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255> virtual-address A.B.C.D" "g-ip"
    "1" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255> priority <1-254>" "g-prio"
    "" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255> preempt" "g-on"
    "" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255> no-preempt" "g-stay"
    "" "rl" "interfaces IFACE unit <0-16385> family inet address PREFIX vrrp-group <1-255> accept-data" "g-on"
    "1" "rl" "routing-options autonomous-system <1-4294967295>" "b-as"
    "" "rl" "protocols bgp" "-"
    "" "rl" "protocols bgp group WORD" "-"
    "1" "rl" "protocols bgp group WORD type external" "-"
    "1" "rl" "protocols bgp group WORD type internal" "bg-inner"
    "1" "rl" "protocols bgp group WORD peer-as <1-4294967295>" "bg-as"
    "" "rl" "protocols bgp group WORD export WORD" "bg-out"
    "" "rl" "protocols bgp group WORD neighbor A.B.C.D" "b-peer"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D peer-as <1-4294967295>" "bp-as"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D description LINE" "bp-desc"
    "" "rl" "protocols bgp group WORD neighbor A.B.C.D shutdown" "bp-off"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D multihop ttl <1-255>" "bp-hops"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D local-address A.B.C.D" "bp-from"
    "" "rl" "protocols bgp group WORD neighbor A.B.C.D export WORD" "bp-out"
    "" "rl" "policy-options policy-statement WORD from protocol ospf" "p-ospf"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol ospf" "pt-ospf"
    "1" "rl" "policy-options policy-statement WORD then next-hop self" "p-self"
    "1" "rl" "policy-options policy-statement WORD term WORD then next-hop self" "pt-self"
    "" "rl" "protocols ospf3 area A.B.C.D" "-"
    "" "rl" "protocols ospf3 area A.B.C.D interface WORD" "o6-if"
    "" "rl" "protocols ospf3 area A.B.C.D interface WORD passive" "o6-quiet"
    "1" "rl" "protocols ospf3 area A.B.C.D interface WORD metric <1-65535>" "o6-cost"
    "" "rl" "protocols ospf3 export WORD" "o6-export"
    "" "rl" "policy-options policy-statement WORD from route-filter X:X::X/N exact" "p6-filter"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter X:X::X/N exact" "pt6-filter"
    "" "sl" "interfaces IFACE unit <0-16385> family ethernet-switching" "u-sw"
    "1" "sl" "interfaces IFACE unit <0-16385> family ethernet-switching interface-mode access" "u-access"
    "1" "sl" "interfaces IFACE unit <0-16385> family ethernet-switching interface-mode trunk" "u-trunk"
    "" "sl" "interfaces IFACE unit <0-16385> family ethernet-switching vlan members WORD" "u-member"
    "" "sl" "vlans WORD" "vlan"
    "1" "sl" "vlans WORD vlan-id <1-4094>" "v-id"
    "1" "sl" "vlans WORD description LINE" "v-desc"
    "1" "sl" "vlans WORD l3-interface WORD" "v-l3"
    "1" "" "routing-options router-id A.B.C.D" "rid"
    "" "" "routing-options static route PREFIX next-hop A.B.C.D" "r-via"
    "" "" "routing-options static route PREFIX next-hop IFACE" "r-out"
    "" "" "routing-options static route PREFIX discard" "r-null"
    "" "" "routing-options static route PREFIX reject" "r-null"
    "1" "" "routing-options static route PREFIX preference <0-255>" "r-pref"
    "" "" "routing-options static route PREFIX qualified-next-hop A.B.C.D" "r-via"
    "1" "" "routing-options static route PREFIX qualified-next-hop A.B.C.D preference <0-255>" "r-qpref"
    "" "rl" "protocols ospf area A.B.C.D" "-"
    "" "rl" "protocols ospf area <0-4294967295>" "-"
    "" "rl" "protocols ospf area A.B.C.D interface WORD" "o-if"
    "" "rl" "protocols ospf area A.B.C.D interface WORD passive" "o-quiet"
    "" "rl" "protocols ospf area A.B.C.D interface WORD disable" "o-off"
    "1" "rl" "protocols ospf area A.B.C.D interface WORD metric <1-65535>" "o-cost"
    "1" "rl" "protocols ospf area A.B.C.D interface WORD priority <0-255>" "o-prio"
    "1" "rl" "protocols ospf area A.B.C.D interface WORD interface-type p2p" "o-if"
    "" "rl" "protocols ospf export WORD" "o-export"
    "" "rl" "interfaces IFACE unit <0-16385> family iso" "gp-iso"
    "" "rl" "interfaces IFACE unit <0-16385> family iso address WORD" "gp-net"
    "" "rl" "protocols rip group WORD" "gp-rip"
    "" "rl" "protocols rip group WORD export WORD" "gp-rip-out"
    "" "rl" "protocols rip group WORD neighbor WORD" "gp-rip-if"
    "1" "rl" "protocols rip group WORD neighbor WORD send none" "gp-rip-quiet"
    "1" "rl" "protocols rip group WORD neighbor WORD send multicast" "gp-rip-if"
    "" "rl" "protocols isis" "gp-isis"
    "" "rl" "protocols isis export WORD" "gp-isis-out"
    "" "rl" "protocols isis level <1-2> disable" "gp-isis-lv"
    "" "rl" "protocols isis level <1-2> wide-metrics-only" "gp-isis-wide"
    "" "rl" "protocols isis interface WORD" "gp-isis-if"
    "" "rl" "protocols isis interface WORD passive" "gp-isis-quiet"
    "1" "rl" "protocols isis interface WORD level <1-2> metric <1-16777215>" "gp-isis-cost"
    "" "rl" "policy-options policy-statement WORD from protocol rip" "p-rip"
    "" "rl" "policy-options policy-statement WORD from protocol isis" "p-isis"
    "" "rl" "policy-options policy-statement WORD from interface WORD" "p-port"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol rip" "pt-rip"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol isis" "pt-isis"
    "" "rl" "policy-options policy-statement WORD term WORD from interface WORD" "pt-port"
    "" "sl" "protocols rstp" "s-rstp"
    "1" "sl" "protocols rstp bridge-priority WORD" "s-prio"
    "" "sl" "protocols rstp interface WORD" "s-if"
    "" "sl" "protocols rstp interface WORD edge" "s-edge"
    "" "sl" "protocols rstp interface WORD disable" "s-if"
    "1" "sl" "protocols rstp interface WORD mode point-to-point" "s-if"
    "1" "sl" "protocols rstp interface WORD cost <1-200000000>" "s-cost"
    "1" "sl" "protocols rstp interface WORD priority <0-240>" "s-port"
    "" "sl" "protocols mstp" "s-mstp"
    "1" "sl" "protocols mstp bridge-priority WORD" "s-prio"
    "" "sl" "protocols mstp interface WORD" "s-if"
    "" "sl" "protocols mstp interface WORD edge" "s-edge"
    "1" "sl" "protocols mstp interface WORD cost <1-200000000>" "s-cost"
    "1" "sl" "protocols mstp interface WORD priority <0-240>" "s-port"
    "" "" "protocols lldp interface WORD" "-"
    "1" "" "interfaces IFACE unit <0-16385> family inet filter input WORD" "f-in"
    "1" "" "interfaces IFACE unit <0-16385> family inet6 filter input WORD" "f6-in"
    "1" "" "interfaces IFACE unit <0-16385> family inet filter output WORD" "f-out"
    "1" "" "interfaces IFACE unit <0-16385> family inet6 filter output WORD" "f6-out"
    "" "" "firewall family inet filter WORD term WORD" "f-term"
    "" "" "firewall family inet6 filter WORD term WORD" "f6-term"
    "" "" "firewall family inet filter WORD term WORD from source-address PREFIX" "f-src"
    "" "" "firewall family inet6 filter WORD term WORD from source-address X:X::X/N" "f6-src"
    "" "" "firewall family inet filter WORD term WORD from destination-address PREFIX" "f-dst"
    "" "" "firewall family inet6 filter WORD term WORD from destination-address X:X::X/N" "f6-dst"
    "1" "" "firewall family inet filter WORD term WORD from protocol icmp" "f-icmp"
    "1" "" "firewall family inet6 filter WORD term WORD from next-header icmp6" "f6-icmp"
    "1" "" "firewall family inet filter WORD term WORD from protocol tcp" "f-tcp"
    "1" "" "firewall family inet6 filter WORD term WORD from next-header tcp" "f6-tcp"
    "1" "" "firewall family inet filter WORD term WORD from protocol udp" "f-udp"
    "1" "" "firewall family inet6 filter WORD term WORD from next-header udp" "f6-udp"
    "1" "" "firewall family inet filter WORD term WORD from protocol gre" "f-gre"
    "1" "" "firewall family inet filter WORD term WORD from protocol esp" "f-esp"
    "" "" "firewall family inet filter WORD term WORD from source-port WORD" "f-sport"
    "" "" "firewall family inet6 filter WORD term WORD from source-port WORD" "f6-sport"
    "" "" "firewall family inet filter WORD term WORD from destination-port WORD" "f-dport"
    "" "" "firewall family inet6 filter WORD term WORD from destination-port WORD" "f6-dport"
    "" "" "firewall family inet filter WORD term WORD then syslog" "f-log"
    "" "" "firewall family inet filter WORD term WORD then log" "f-log"
    "1" "" "firewall family inet filter WORD term WORD then accept" "f-accept"
    "1" "" "firewall family inet6 filter WORD term WORD then accept" "f6-accept"
    "1" "" "firewall family inet filter WORD term WORD then discard" "f-drop"
    "1" "" "firewall family inet6 filter WORD term WORD then discard" "f6-drop"
    "1" "" "firewall family inet filter WORD term WORD then reject" "f-drop"
    "1" "" "firewall family inet6 filter WORD term WORD then reject" "f6-drop"
    "" "" "system services dhcp-local-server group WORD interface WORD" "x-serve"
    "1" "" "access address-assignment pool WORD family inet network PREFIX" "x-net"
    "1" "" "access address-assignment pool WORD family inet range WORD low A.B.C.D" "x-low"
    "1" "" "access address-assignment pool WORD family inet range WORD high A.B.C.D" "x-high"
    "" "" "access address-assignment pool WORD family inet dhcp-attributes router A.B.C.D" "x-gw"
    "" "" "access address-assignment pool WORD family inet dhcp-attributes name-server A.B.C.D" "x-dns"
    "1" "" "access address-assignment pool WORD family inet dhcp-attributes maximum-lease-time <60-4294967295>" "-"
    "" "" "forwarding-options dhcp-relay server-group WORD A.B.C.D" "x-server"
    "1" "" "forwarding-options dhcp-relay group WORD active-server-group WORD" "x-active"
    "1" "" "forwarding-options dhcp-relay active-server-group WORD" "x-active-all"
    "" "" "forwarding-options dhcp-relay group WORD interface WORD" "x-relay"
    "1" "rl" "security ike proposal WORD authentication-method pre-shared-keys" "v-kp"
    "1" "rl" "security ike proposal WORD dh-group WORD" "v-kp-group"
    "1" "rl" "security ike proposal WORD authentication-algorithm WORD" "v-kp-hash"
    "1" "rl" "security ike proposal WORD encryption-algorithm WORD" "v-kp-enc"
    "1" "rl" "security ike proposal WORD lifetime-seconds <180-86400>" "v-kp"
    "1" "rl" "security ike policy WORD mode main" "-"
    "" "rl" "security ike policy WORD proposals WORD" "v-kq-prop"
    "1" "rl" "security ike policy WORD pre-shared-key ascii-text LINE" "v-kq-key"
    "1" "rl" "security ike gateway WORD ike-policy WORD" "v-gw-pol"
    "1" "rl" "security ike gateway WORD address A.B.C.D" "v-gw-to"
    "1" "rl" "security ike gateway WORD external-interface IFACE" "v-gw-out"
    "1" "rl" "security ike gateway WORD local-address A.B.C.D" "v-gw-me"
    "1" "rl" "security ike gateway WORD version v1-only" "-"
    "1" "rl" "security ipsec proposal WORD protocol esp" "v-sp"
    "1" "rl" "security ipsec proposal WORD authentication-algorithm WORD" "v-sp-hash"
    "1" "rl" "security ipsec proposal WORD encryption-algorithm WORD" "v-sp-enc"
    "1" "rl" "security ipsec proposal WORD lifetime-seconds <180-86400>" "v-sp"
    "1" "rl" "security ipsec policy WORD perfect-forward-secrecy keys WORD" "v-sq-pfs"
    "" "rl" "security ipsec policy WORD proposals WORD" "v-sq-prop"
    "1" "rl" "security ipsec vpn WORD bind-interface IFACE" "v-vpn-bind"
    "1" "rl" "security ipsec vpn WORD ike gateway WORD" "v-vpn-gw"
    "1" "rl" "security ipsec vpn WORD ike ipsec-policy WORD" "v-vpn-pol"
    "1" "rl" "security ipsec vpn WORD establish-tunnels immediately" "-"
    "" "rl" "security nat source rule-set WORD from interface WORD" "x-from"
    "" "rl" "security nat source rule-set WORD to interface WORD" "x-to"
    "" "rl" "security nat source rule-set WORD rule WORD match source-address PREFIX" "x-src"
    "" "rl" "security nat source rule-set WORD rule WORD match destination-address PREFIX" "x-dst"
    "" "rl" "security nat source rule-set WORD rule WORD match protocol icmp" "x-icmp"
    "" "rl" "security nat source rule-set WORD rule WORD match protocol tcp" "x-tcp"
    "" "rl" "security nat source rule-set WORD rule WORD match protocol udp" "x-udp"
    "" "rl" "security nat source rule-set WORD rule WORD match destination-port WORD" "x-dport"
    "1" "rl" "security nat source rule-set WORD rule WORD then source-nat interface" "x-hide"
    "1" "rl" "security nat source rule-set WORD rule WORD then source-nat off" "x-plain"
    "" "rl" "policy-options policy-statement WORD" "-"
    "" "rl" "policy-options policy-statement WORD from protocol static" "p-static"
    "" "rl" "policy-options policy-statement WORD from protocol direct" "p-direct"
    "" "rl" "policy-options policy-statement WORD from route-filter PREFIX exact" "p-filter"
    "1" "rl" "policy-options policy-statement WORD then accept" "p-accept"
    "1" "rl" "policy-options policy-statement WORD then reject" "p-reject"
    "" "rl" "policy-options policy-statement WORD from protocol bgp" "p-bgp"
    "" "rl" "policy-options policy-statement WORD from protocol aggregate" "p-aggregate"
    "" "rl" "policy-options policy-statement WORD from policy WORD" "p-use"
    "" "rl" "policy-options policy-statement WORD from route-filter PREFIX orlonger" "p-long"
    "" "rl" "policy-options policy-statement WORD from route-filter PREFIX longer" "p-longer"
    "" "rl" "policy-options policy-statement WORD from route-filter PREFIX upto WORD" "p-upto"
    "" "rl" "policy-options policy-statement WORD from route-filter PREFIX prefix-length-range WORD" "p-range"
    "1" "rl" "policy-options policy-statement WORD then local-preference <0-4294967295>" "p-pref"
    "1" "rl" "policy-options policy-statement WORD then metric <0-4294967295>" "p-med"
    "1" "rl" "policy-options policy-statement WORD then as-path-prepend LINE" "p-path"
    "1" "rl" "policy-options policy-statement WORD then next-hop A.B.C.D" "p-hop"
    "" "rl" "policy-options policy-statement WORD then next policy" "p-next"
    "" "rl" "policy-options community WORD members LINE" "cm-def"
    "" "rl" "policy-options policy-statement WORD from community WORD" "p-comm"
    "" "rl" "policy-options policy-statement WORD then community add WORD" "p-cadd"
    "1" "rl" "policy-options policy-statement WORD then community set WORD" "p-cset"
    "" "rl" "policy-options policy-statement WORD term WORD from community WORD" "pt-comm"
    "" "rl" "policy-options policy-statement WORD term WORD then community add WORD" "pt-cadd"
    "1" "rl" "policy-options policy-statement WORD term WORD then community set WORD" "pt-cset"
    "" "rl" "routing-options aggregate route PREFIX" "r-agg"
    "" "rl" "routing-options aggregate route PREFIX discard" "r-agg"
    "1" "rl" "protocols bgp group WORD cluster A.B.C.D" "bg-client"
    "" "rl" "protocols bgp group WORD import WORD" "bg-in"
    "1" "rl" "protocols bgp group WORD authentication-key LINE" "bg-key"
    "" "rl" "protocols bgp group WORD multipath" "bgm-group"
    "1" "rl" "protocols bgp group WORD hold-time <3-65535>" "bg-hold"
    "" "rl" "protocols bgp group WORD neighbor A.B.C.D import WORD" "bp-in"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D authentication-key LINE" "bp-key"
    "1" "rl" "protocols bgp group WORD neighbor A.B.C.D hold-time <3-65535>" "bp-hold"
    "" "rl" "policy-options policy-statement WORD term WORD" "-"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol bgp" "pt-bgp"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol aggregate" "pt-aggregate"
    "" "rl" "policy-options policy-statement WORD term WORD from policy WORD" "pt-use"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter PREFIX orlonger" "pt-long"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter PREFIX longer" "pt-longer"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter PREFIX upto WORD" "pt-upto"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter PREFIX prefix-length-range WORD" "pt-range"
    "1" "rl" "policy-options policy-statement WORD term WORD then local-preference <0-4294967295>" "pt-pref"
    "1" "rl" "policy-options policy-statement WORD term WORD then metric <0-4294967295>" "pt-med"
    "1" "rl" "policy-options policy-statement WORD term WORD then as-path-prepend LINE" "pt-path"
    "1" "rl" "policy-options policy-statement WORD term WORD then next-hop A.B.C.D" "pt-hop"
    "" "rl" "policy-options policy-statement WORD term WORD then next policy" "pt-next"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol static" "pt-static"
    "" "rl" "policy-options policy-statement WORD term WORD from protocol direct" "pt-direct"
    "" "rl" "policy-options policy-statement WORD term WORD from route-filter PREFIX exact" "pt-filter"
    "1" "rl" "policy-options policy-statement WORD term WORD then accept" "pt-accept"
    "1" "rl" "policy-options policy-statement WORD term WORD then reject" "pt-reject"
};
const JUNOS_LATER: &str = "access access-profile apply-groups bridge-domains chassis class-of-service event-options firewall forwarding-options groups \
    logical-systems poe routing-instances security services snmp switch-options virtual-chassis system interfaces protocols routing-options policy-options";

static SRL: &[Cmd] = crate::commands! {
    "1" "" "system name host-name WORD" "host"
    "1" "" "system banner login-banner LINE" "banner"
    "1" "" "system banner motd-banner LINE" "-"
    "1" "" "system lldp admin-state enable" "-"
    "" "" "interface IFACE" "port"
    "1" "" "interface IFACE admin-state enable" "on"
    "1" "" "interface IFACE admin-state disable" "off"
    "1" "" "interface IFACE description LINE" "desc"
    "1" "" "interface IFACE vlan-tagging true" "tagging"
    "1" "" "interface IFACE ethernet aggregate-id WORD" "k-in"
    "1" "" "interface IFACE lag lag-type lacp" "k-active"
    "1" "" "interface IFACE lag lag-type static" "-"
    "1" "" "interface IFACE lag lacp lacp-mode ACTIVE" "-"
    "1" "" "interface IFACE lag lacp lacp-mode PASSIVE" "k-passive"
    "1" "" "interface IFACE lag lacp interval FAST" "-"
    "1" "" "interface IFACE lag lacp interval SLOW" "-"
    "1" "" "interface IFACE lag min-links <1-64>" "-"
    "1" "rl" "network-instance WORD protocols ospf instance WORD version ospf-v3" "o-three"
    "" "rl" "routing-policy prefix-set WORD prefix X:X::X/N mask-length-range exact" "y6-set"
    "1" "rl" "network-instance WORD protocols ospf instance WORD address-family ipv6-unicast" "-"
    "1" "" "interface IFACE vlan-tagging false" "no-tagging"
    "" "" "interface IFACE subinterface <0-9999>" "unit"
    "1" "" "interface IFACE subinterface <0-9999> description LINE" "u-desc"
    "1" "sl" "interface IFACE subinterface <0-9999> type bridged" "u-sw"
    "1" "" "interface IFACE subinterface <0-9999> type routed" "unit"
    "1" "" "interface IFACE subinterface <0-9999> admin-state enable" "unit"
    "1" "" "interface IFACE subinterface <0-9999> admin-state disable" "u-off"
    "1" "" "interface IFACE subinterface <0-9999> vlan encap untagged" "u-plain"
    "3" "" "interface IFACE subinterface <0-9999> vlan encap single-tagged vlan-id <1-4094>" "u-vlan"
    "" "" "interface IFACE subinterface <0-9999> ipv4" "unit"
    "1" "" "interface IFACE subinterface <0-9999> ipv4 admin-state enable" "unit"
    "1" "" "interface IFACE subinterface <0-9999> ipv4 admin-state disable" "u-no-ip"
    "" "" "interface IFACE subinterface <0-9999> ipv4 address PREFIX" "u-addr"
    "" "" "interface IFACE subinterface <0-9999> ipv6" "unit"
    "1" "" "interface IFACE subinterface <0-9999> ipv6 admin-state enable" "unit"
    "" "" "interface IFACE subinterface <0-9999> ipv6 address X:X::X/N" "u-six"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv6 router-advertisement router-role admin-state enable" "u-tell"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv6 router-advertisement router-role admin-state disable" "unit"
    "1" "" "interface IFACE subinterface <0-9999> ipv4 dhcp-relay admin-state enable" "-"
    "" "" "interface IFACE subinterface <0-9999> ipv4 dhcp-relay server A.B.C.D" "x-at"
    "" "" "network-instance WORD" "ni"
    "1" "" "network-instance WORD type default" "ni"
    "" "" "acl acl-filter WORD type ipv4" "-"
    "" "" "acl acl-filter WORD type ipv6" "-"
    "" "" "acl acl-filter WORD type ipv4 entry <1-65535>" "f-term"
    "" "" "acl acl-filter WORD type ipv6 entry <1-65535>" "f6-term"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 source-ip prefix PREFIX" "f-src"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match ipv6 source-ip prefix X:X::X/N" "f6-src"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 destination-ip prefix PREFIX" "f-dst"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match ipv6 destination-ip prefix X:X::X/N" "f6-dst"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 protocol icmp" "f-icmp"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match ipv6 next-header icmp6" "f6-icmp"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 protocol tcp" "f-tcp"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match ipv6 next-header tcp" "f6-tcp"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 protocol udp" "f-udp"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match ipv6 next-header udp" "f6-udp"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 protocol gre" "f-gre"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match ipv4 protocol esp" "f-esp"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport source-port value WORD" "f-sport"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport source-port value WORD" "f6-sport"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport source-port range start WORD" "f-slow"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport source-port range start WORD" "f6-slow"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport source-port range end WORD" "f-shigh"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport source-port range end WORD" "f6-shigh"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport destination-port value WORD" "f-dport"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport destination-port value WORD" "f6-dport"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport destination-port range start WORD" "f-dlow"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport destination-port range start WORD" "f6-dlow"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> match transport destination-port range end WORD" "f-dhigh"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> match transport destination-port range end WORD" "f6-dhigh"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> action log true" "f-log"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> action log false" "f-quiet"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> action accept" "f-accept"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> action accept" "f6-accept"
    "1" "" "acl acl-filter WORD type ipv4 entry <1-65535> action drop" "f-drop"
    "1" "" "acl acl-filter WORD type ipv6 entry <1-65535> action drop" "f6-drop"
    "" "" "acl interface WORD" "-"
    "" "" "acl interface WORD input acl-filter WORD type ipv4" "f-at-in"
    "" "" "acl interface WORD input acl-filter WORD type ipv6" "f6-at-in"
    "" "" "acl interface WORD output acl-filter WORD type ipv4" "f-at-out"
    "" "" "acl interface WORD output acl-filter WORD type ipv6" "f6-at-out"
    "" "rl" "routing-policy prefix-set WORD prefix PREFIX mask-length-range exact" "y-set"
    "" "rl" "routing-policy prefix-set WORD prefix PREFIX mask-length-range WORD" "y-range"
    "1" "rl" "routing-policy policy WORD default-action policy-result next-policy" "y-rest-next"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol aggregate" "y-agg"
    "1" "rl" "routing-policy policy WORD statement WORD action policy-result next-policy" "y-next"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp local-preference set <0-4294967295>" "y-pref"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp med set <0-4294967295>" "y-med"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp as-path prepend as-number <1-4294967295>" "y-path"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp as-path prepend repeat-n <1-50>" "y-times"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp next-hop set A.B.C.D" "y-hop"
    "" "rl" "routing-policy community-set WORD member WORD" "y-mark"
    "1" "rl" "routing-policy community-set WORD match-set-options any" "y-many"
    "1" "rl" "routing-policy community-set WORD match-set-options all" "y-every"
    "1" "rl" "routing-policy policy WORD statement WORD match bgp community-set WORD" "y-comm"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp communities add WORD" "y-cadd"
    "1" "rl" "routing-policy policy WORD statement WORD action bgp communities replace WORD" "y-cset"
    "" "rl" "network-instance WORD aggregate-routes route PREFIX" "b-agg"
    "1" "rl" "network-instance WORD aggregate-routes route PREFIX admin-state enable" "b-agg"
    "1" "rl" "network-instance WORD aggregate-routes route PREFIX summary-only true" "b-agg-only"
    "1" "rl" "network-instance WORD aggregate-routes route PREFIX summary-only false" "b-agg"
    "" "rl" "network-instance WORD protocols bgp group WORD import-policy WORD" "bg-in"
    "1" "rl" "network-instance WORD protocols bgp group WORD authentication keychain WORD" "bg-chain"
    "1" "rl" "network-instance WORD protocols bgp afi-safi ipv4-unicast multipath ebgp maximum-paths <1-64>" "bgm-e"
    "1" "rl" "network-instance WORD protocols bgp afi-safi ipv4-unicast multipath ibgp maximum-paths <1-64>" "bgm-i"
    "1" "rl" "network-instance WORD protocols bgp group WORD timers hold-time <3-65535>" "bg-hold"
    "1" "rl" "network-instance WORD protocols bgp group WORD timers keepalive-interval <1-21845>" "bg-alive"
    "1" "rl" "network-instance WORD protocols bgp group WORD route-reflector client true" "bg-client"
    "1" "rl" "network-instance WORD protocols bgp group WORD route-reflector cluster-id A.B.C.D" "-"
    "" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D import-policy WORD" "bp-in"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D authentication keychain WORD" "bp-chain"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D timers hold-time <3-65535>" "bp-hold"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D timers keepalive-interval <1-21845>" "bp-alive"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D route-reflector client true" "bp-client"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D route-reflector cluster-id A.B.C.D" "-"
    "1" "rl" "system authentication keychain WORD admin-state enable" "-"
    "1" "rl" "system authentication keychain WORD type tcp-md5" "-"
    "1" "rl" "system authentication keychain WORD key <0-255> admin-state enable" "-"
    "1" "rl" "system authentication keychain WORD key <0-255> algorithm md5" "-"
    "1" "rl" "system authentication keychain WORD key <0-255> authentication-key LINE" "k-key"
    "" "rl" "routing-policy policy WORD" "-"
    "1" "rl" "routing-policy policy WORD default-action policy-result accept" "y-rest-accept"
    "1" "rl" "routing-policy policy WORD default-action policy-result reject" "y-rest-reject"
    "" "rl" "routing-policy policy WORD statement WORD" "-"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol static" "y-static"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol local" "y-local"
    "1" "rl" "routing-policy policy WORD statement WORD match prefix-set WORD" "y-use"
    "1" "rl" "routing-policy policy WORD statement WORD action policy-result accept" "y-accept"
    "1" "rl" "routing-policy policy WORD statement WORD action policy-result reject" "y-reject"
    "1" "" "network-instance WORD type ip-vrf" "ni-vrf"
    "1" "sl" "network-instance WORD type mac-vrf" "ni-mac"
    "1" "" "network-instance WORD admin-state enable" "ni"
    "1" "" "network-instance WORD admin-state disable" "ni-off"
    "1" "" "network-instance WORD description LINE" "ni-desc"
    "" "" "network-instance WORD interface WORD" "ni-if"
    "1" "rl" "network-instance WORD router-id A.B.C.D" "ni-rid"
    "" "" "network-instance WORD static-routes route PREFIX" "-"
    "1" "" "network-instance WORD static-routes route PREFIX admin-state enable" "-"
    "1" "" "network-instance WORD static-routes route PREFIX admin-state disable" "r-off"
    "1" "" "network-instance WORD static-routes route PREFIX next-hop-group WORD" "r-group"
    "1" "" "network-instance WORD static-routes route PREFIX preference <0-255>" "r-pref"
    "" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255>" "g-on"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255> admin-state enable" "g-on"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255> virtual-address A.B.C.D" "g-ip"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255> priority <1-254>" "g-prio"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255> preempt true" "g-on"
    "1" "rl" "interface IFACE subinterface <0-9999> ipv4 address PREFIX vrrp vrrp-group <1-255> preempt false" "g-stay"
    "" "rl" "network-instance WORD protocols bgp" "-"
    "1" "rl" "network-instance WORD protocols bgp admin-state enable" "-"
    "1" "rl" "network-instance WORD protocols bgp admin-state disable" "b-stop"
    "1" "rl" "network-instance WORD protocols bgp autonomous-system <1-4294967295>" "b-as"
    "1" "rl" "network-instance WORD protocols bgp router-id A.B.C.D" "b-rid"
    "1" "rl" "network-instance WORD protocols bgp afi-safi ipv4-unicast admin-state enable" "-"
    "1" "rl" "network-instance WORD protocols bgp ebgp-default-policy import-reject-all false" "-"
    "1" "rl" "network-instance WORD protocols bgp ebgp-default-policy import-reject-all true" "-"
    "1" "rl" "network-instance WORD protocols bgp ebgp-default-policy export-reject-all false" "-"
    "1" "rl" "network-instance WORD protocols bgp ebgp-default-policy export-reject-all true" "-"
    "" "rl" "network-instance WORD protocols bgp group WORD" "-"
    "1" "rl" "network-instance WORD protocols bgp group WORD peer-as <1-4294967295>" "bg-as"
    "" "rl" "network-instance WORD protocols bgp group WORD export-policy WORD" "bg-out"
    "" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D" "b-peer"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D peer-group WORD" "bp-group"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D peer-as <1-4294967295>" "bp-as"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D description LINE" "bp-desc"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D admin-state enable" "b-peer"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D admin-state disable" "bp-off"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D multihop admin-state enable" "b-peer"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D multihop maximum-hops <1-255>" "bp-hops"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D transport local-address A.B.C.D" "bp-from"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D next-hop-self true" "bp-self"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D next-hop-self false" "b-peer"
    "1" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D send-default-route ipv4-unicast true" "bp-default"
    "" "rl" "network-instance WORD protocols bgp neighbor A.B.C.D export-policy WORD" "bp-out"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol ospfv2" "y-ospf"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol isis" "y-isis"
    "" "rl" "network-instance WORD protocols isis instance WORD" "gp-isis"
    "1" "rl" "network-instance WORD protocols isis instance WORD admin-state enable" "gp-isis-on"
    "1" "rl" "network-instance WORD protocols isis instance WORD admin-state disable" "gp-isis"
    "1" "rl" "network-instance WORD protocols isis instance WORD level-capability L1" "gp-isis-cap1"
    "1" "rl" "network-instance WORD protocols isis instance WORD level-capability L2" "gp-isis-cap2"
    "1" "rl" "network-instance WORD protocols isis instance WORD level-capability L1L2" "gp-isis-cap12"
    "" "rl" "network-instance WORD protocols isis instance WORD net WORD" "gp-net"
    "1" "rl" "network-instance WORD protocols isis instance WORD export-policy WORD" "gp-isis-out"
    "1" "rl" "network-instance WORD protocols isis instance WORD level <1-2> metric-style wide" "gp-isis-wide"
    "1" "rl" "network-instance WORD protocols isis instance WORD level <1-2> metric-style narrow" "gp-isis"
    "" "rl" "network-instance WORD protocols isis instance WORD interface WORD" "gp-isis-if"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD admin-state enable" "gp-isis-if"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD circuit-type point-to-point" "gp-isis-if"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD ipv4-unicast admin-state enable" "gp-isis-if"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD passive true" "gp-isis-quiet"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD passive false" "gp-isis-if"
    "1" "rl" "network-instance WORD protocols isis instance WORD interface WORD level <1-2> metric <1-16777215>" "gp-isis-cost"
    "1" "rl" "routing-policy policy WORD statement WORD match protocol bgp" "y-bgp"
    "" "" "network-instance WORD static-routes route X:X::X/N" "-"
    "1" "" "network-instance WORD static-routes route X:X::X/N admin-state enable" "-"
    "1" "" "network-instance WORD static-routes route X:X::X/N next-hop-group WORD" "z6-group"
    "1" "" "network-instance WORD static-routes route X:X::X/N preference <0-255>" "z6-pref"
    "1" "" "network-instance WORD next-hop-groups group WORD nexthop <0-65535> ip-address X:X::X" "g-via6"
    "" "" "network-instance WORD next-hop-groups group WORD" "-"
    "1" "" "network-instance WORD next-hop-groups group WORD admin-state enable" "-"
    "" "" "network-instance WORD next-hop-groups group WORD blackhole" "g-null"
    "1" "" "network-instance WORD next-hop-groups group WORD blackhole generate-icmp true" "g-null"
    "" "" "network-instance WORD next-hop-groups group WORD nexthop <0-65535>" "-"
    "1" "" "network-instance WORD next-hop-groups group WORD nexthop <0-65535> ip-address A.B.C.D" "g-via"
    "" "rl" "network-instance WORD protocols ospf instance WORD" "o"
    "1" "rl" "network-instance WORD protocols ospf instance WORD version ospf-v2" "o"
    "1" "rl" "network-instance WORD protocols ospf instance WORD admin-state enable" "o-on"
    "1" "rl" "network-instance WORD protocols ospf instance WORD admin-state disable" "o"
    "1" "rl" "network-instance WORD protocols ospf instance WORD router-id A.B.C.D" "o-rid"
    "1" "rl" "network-instance WORD protocols ospf instance WORD export-policy WORD" "o-export"
    "" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D" "o"
    "" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD" "o-if"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD admin-state enable" "o-if"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD interface-type point-to-point" "o-if"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD interface-type broadcast" "o-if"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD passive true" "o-quiet"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD passive false" "o-if"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD metric <1-65535>" "o-cost"
    "1" "rl" "network-instance WORD protocols ospf instance WORD area A.B.C.D interface WORD priority <0-255>" "o-prio"
};
const SRL_LATER: &str = "acl bfd oam platform qos routing-policy tunnel tunnel-interface system interface network-instance";

/// Statements of a vendor for a kind of device.
pub(crate) fn statements(v: Vendor, kind: Kind) -> Vec<&'static Cmd> {
    let k = match kind {
        Kind::Router => 'r',
        Kind::Switch => 's',
        _ => 'l',
    };
    (if v == Vendor::Juniper { JUNOS } else { SRL }).iter().filter(|c| c.only.is_empty() || c.only.contains(k)).collect()
}

/// What stands before a statement in the text: `set ` or `set / `.
fn head(v: Vendor) -> &'static str {
    if v == Vendor::Juniper { "set " } else { "set / " }
}

/// Names an interface can have in the text, whether it exists or not.
fn port_like(v: Vendor, s: &str) -> Option<String> {
    let s = s.to_lowercase();
    let digits = |t: &str, n: usize| t.split('/').count() == n && t.split('/').all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()));
    let base = s.split('.').next().unwrap_or("");
    let good = if v == Vendor::Juniper {
        matches!(base, "irb" | "lo0" | "gr-0/0/0" | "st0" | "me0" | "em0" | "fxp0" | "vme") || ["ge-", "xe-", "et-", "mge-"].iter().any(|p| base.strip_prefix(p).is_some_and(|r| digits(r, 3))) || base.strip_prefix("ae").is_some_and(|r| digits(r, 1))
    } else {
        matches!(base, "mgmt0" | "system0") || base.strip_prefix("ethernet-").is_some_and(|r| digits(r, 2)) || ["irb", "lo", "lag"].iter().any(|p| base.strip_prefix(p).is_some_and(|r| digits(r, 1)))
    };
    good.then_some(s)
}

fn grammar<'a>(v: Vendor, kind: Kind, iface: &'a dyn Fn(&str) -> Option<String>, d: Option<&Device>) -> Table<'a> {
    let mut types: Vec<String> = d.iter().flat_map(|d| d.ifaces.iter().filter(|f| f.kind == PortKind::Physical).map(|f| f.name.clone())).collect();
    types.extend((if v == Vendor::Juniper { &["irb", "lo0"] } else { &["irb0", "lo0"] }).map(String::from));
    Table { cmds: statements(v, kind), iface, types }
}

/// A statement written out in full: every word, whether it is complete, and how many words are its value.
struct Told {
    words: Vec<String>,
    full: bool,
    value: usize,
}

/// An area is written as an address, and ge-0/0/1.5 is short for its unit 5. None: SR Linux knows no such short form.
fn spell(v: Vendor, line: &str) -> Option<String> {
    let mut parts: Vec<String> = line.split(' ').map(String::from).collect();
    if parts[0].starts_with("prot") || parts[0].starts_with("net") {
        for i in 1..parts.len() {
            if let (true, Ok(n)) = ("area".starts_with(&parts[i - 1]) && parts[i - 1].len() > 1, parts[i].parse::<u32>()) {
                parts[i] = Ip::from(n).to_string();
            }
        }
    }
    if parts[0].starts_with("int") && parts.len() > 1 {
        if let Some((p, u)) = parts[1].split_once('.').filter(|x| x.1.parse::<u16>().is_ok()) {
            if v == Vendor::Nokia {
                return None;
            }
            parts[1] = format!("{p} unit {u}");
        }
    }
    Some(parts.join(" "))
}

fn read(v: Vendor, kind: Kind, line: &str) -> Result<Told, Match> {
    let iface = |s: &str| port_like(v, s);
    let line = &spell(v, line).ok_or(Match::Invalid(10))?;
    let (mut words, cmd) = grammar(v, kind, &iface, None).canon(line)?;
    let line_end = cmd.as_ref().is_some_and(|c| c.0.pat.ends_with("LINE"));
    if line_end {
        let t = words.last_mut().unwrap();
        *t = quote(&unquote(t));
    }
    Ok(Told { full: cmd.is_some(), value: cmd.and_then(|c| c.0.modes.parse().ok()).unwrap_or(0), words })
}

pub(crate) fn unquote(s: &str) -> String {
    let t = s.trim();
    match t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        Some(x) => {
            let mut out = String::new();
            let mut c = x.chars();
            while let Some(a) = c.next() {
                match a {
                    '\\' => match c.next() {
                        Some('n') => out.push('\n'),
                        Some(b) => out.push(b),
                        None => {}
                    },
                    _ => out.push(a),
                }
            }
            out
        }
        None => t.to_string(),
    }
}
fn quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c)) {
        return s.into();
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

/// A statement with its head again. What is switched off stands in a line of its own.
fn headed(h: &str, l: &str) -> String {
    if apart(l).is_some() { l.into() } else { format!("{h}{l}") }
}
const ASLEEP: &str = "deactivate ";
/// A remark at a statement: its path, and the text in quotes.
const REMARK: &str = "annotate ";

/// A line about a statement instead of one: what it says, the statement, and what follows.
fn apart(l: &str) -> Option<(&'static str, &str, &str)> {
    if let Some(p) = l.strip_prefix(ASLEEP) {
        return Some((ASLEEP, p, ""));
    }
    let p = l.strip_prefix(REMARK)?;
    let i = p.find(" \"")?;
    Some((REMARK, &p[..i], &p[i..]))
}
/// The statement a line is, or speaks about.
fn subject(l: &str) -> &str {
    apart(l).map_or(l, |x| x.1)
}

fn under(line: &str, path: &str) -> bool {
    line == path || path.is_empty() || line.strip_prefix(path).is_some_and(|r| r.starts_with(' '))
}

/// `text` without its heads; statements only.
fn put(list: &mut Vec<String>, t: &Told) {
    let line = t.words.join(" ");
    if t.value > 0 {
        let stem = t.words[..t.words.len() - t.value].join(" ") + " ";
        // "then accept" takes the place of "then reject", not of "then metric 5".
        let free = t.words.last().is_some_and(|w| w.starts_with('"'));
        if let Some(i) = list.iter().position(|l| l.strip_prefix(&stem).is_some_and(|r| free || r.split(' ').count() == t.value && !(stem.ends_with(" then ") && matches!(r, "syslog" | "log")))) {
            list[i] = line;
            return;
        }
    }
    if list.iter().any(|l| under(l, &line)) {
        return;
    }
    // A statement that only opened what the new one fills.
    list.retain(|l| !under(&line, l));
    // Beside its brothers, so that the text stays in order.
    let mut up = t.words.len() - 1;
    let at = loop {
        if up == 0 {
            break list.len();
        }
        let stem = t.words[..up].join(" ");
        if let Some(i) = list.iter().rposition(|l| under(l, &stem)) {
            break i + 1;
        }
        up -= 1;
    };
    list.insert(at, line);
}

/// Takes away a statement and everything under it. False: there was none.
fn drop(v: Vendor, kind: Kind, list: &mut Vec<String>, words: &[String]) -> bool {
    let path = words.join(" ");
    let n = list.len();
    let first = list.iter().position(|l| under(l, &path));
    list.retain(|l| !under(subject(l), &path));
    let Some(at) = first.filter(|_| n != list.len()) else { return false };
    // What contained it stays, empty.
    for k in (2..words.len()).rev() {
        let stem = words[..k].join(" ");
        if list.iter().any(|l| under(l, &stem)) {
            break;
        }
        if read(v, kind, &stem).is_ok_and(|t| t.full && t.value == 0) {
            list.insert(at.min(list.len()), stem);
            break;
        }
    }
    true
}

/// `vlan members [ 10 20 ]` is short for two statements.
fn spread(line: &str) -> Vec<String> {
    match line.split_once('[').and_then(|(a, r)| r.split_once(']').map(|(b, _)| (a, b))) {
        Some((a, b)) if !a.contains('"') => b.split_whitespace().map(|x| format!("{}{x}", a)).collect(),
        _ => vec![line.into()],
    }
}

/// Lines as the text of the device has them, each one read and written out in full. What cannot be read stays as it is.
pub(crate) fn tidy(v: Vendor, kind: Kind, lines: &[String]) -> Vec<String> {
    let h = head(v);
    let mut list = vec![];
    for l in lines {
        let l = l.strip_prefix(h).or(l.strip_prefix("set ")).unwrap_or(l);
        match read(v, kind, l) {
            _ if apart(l).is_some() => list.push(l.into()),
            Ok(t) if t.full => put(&mut list, &t),
            _ => list.push(l.into()),
        }
    }
    list.into_iter().map(|l| headed(h, &l)).collect()
}

/// `interfaces { ge-0/0/0 { disable; } }` as statements.
fn flatten(v: Vendor, text: &str) -> Vec<(usize, String)> {
    let mut path: Vec<String> = vec![];
    let mut out: Vec<(usize, String)> = vec![];
    let mut remark: Option<String> = None;
    for (n, l) in text.lines().enumerate() {
        let t = l.trim();
        if let Some(x) = t.strip_prefix("/*").and_then(|x| x.strip_suffix("*/")).filter(|_| v == Vendor::Juniper) {
            remark = Some(x.trim().replace('"', "'"));
            continue;
        }
        let t = if v == Vendor::Juniper && !t.contains('"') { t.split("/*").next().unwrap_or("").split(" ## ").next().unwrap_or("").trim() } else { t };
        if t.is_empty() || t.starts_with(['#', '[']) || t.starts_with("--{") {
            continue;
        }
        let t = t.strip_prefix("replace:").map_or(t, str::trim);
        let t = match t.strip_prefix("inactive: ") {
            Some(x) => {
                out.push((n + 1, format!("{ASLEEP}{}", format!("{} {}", path.join(" "), x.trim_end_matches(['{', ';']).trim()).trim())));
                x
            }
            None => t,
        };
        if let Some(x) = remark.take_if(|_| t != "}") {
            out.push((n + 1, format!("{REMARK}{} \"{x}\"", format!("{} {}", path.join(" "), t.trim_end_matches(['{', ';']).trim().trim_start_matches("replace: ")).trim())));
        }
        if let Some(x) = t.strip_suffix('{') {
            path.push(x.trim().into());
        } else if t == "}" {
            path.pop();
        } else {
            let t = t.strip_suffix(';').unwrap_or(t).trim();
            out.push((n + 1, format!("{} {t}", path.join(" ")).trim().to_string()));
        }
    }
    out
}

/// Words that name one of several: `unit 0`, `area 0.0.0.0`.
const KEYED: &[&str] = &["unit", "area", "level", "route", "rib", "prefix", "policy-statement", "term", "pool", "range", "rule-set", "rule", "server-group", "family", "qualified-next-hop", "subinterface", "network-instance", "group", "nexthop", "instance", "address", "interface", "filter", "acl-filter", "entry", "prefix-set", "policy", "statement", "vrrp-group", "neighbor"];

/// Stands before the word that is marked as switched off.
const DROWSY: &str = "inactive:\u{1}";

/// Stands before the word a remark belongs to; the remark follows, with other signs for its spaces.
const SAID: char = '\u{2}';
const GAP: char = '\u{3}';

/// A word without its marks.
fn unmarked(w: &str) -> &str {
    let w = w.rsplit(SAID).next().unwrap_or(w);
    w.strip_prefix(DROWSY).unwrap_or(w)
}

/// Statements, what did not fit, and the line of the text each statement came from.
type Taken = (Vec<String>, Vec<(usize, String, &'static str, String)>, BTreeMap<String, usize>);

/// The line with a mark at the statement `path` ends with. `from`: words that are not shown.
fn marked(line: &str, path: &str, from: usize, mark: &str) -> String {
    let n = path.split(' ').count();
    let mut w: Vec<String> = line.split(' ').map(String::from).collect();
    let pair = n > 1 && unmarked(&w[n - 2]) != "interfaces" && (KEYED.contains(&unmarked(&w[n - 2])) || w[n - 1].starts_with(|c: char| c.is_ascii_digit() || c == '"'));
    let k = n - if pair { 2 } else { 1 };
    if k >= from {
        w[k] = format!("{mark}{}", w[k]);
    }
    w.join(" ")
}

/// Statements as nested blocks. `end`: what closes a statement.
fn blocks(lines: &[&str], pad: usize, end: &str, out: &mut Vec<String>) {
    let ind = " ".repeat(pad);
    let split = |l: &str| -> Vec<String> {
        // A text in quotes is one word.
        let mut w: Vec<String> = vec![];
        let mut inside = false;
        for x in l.split(' ') {
            if inside {
                let last = w.last_mut().unwrap();
                *last += " ";
                *last += x;
            } else {
                w.push(x.into());
            }
            if x.matches('"').count() - x.matches("\\\"").count() == 1 {
                inside = !inside;
            }
        }
        w
    };
    let rows: Vec<Vec<String>> = lines.iter().map(|l| split(l)).collect();
    let mut done: Vec<String> = vec![];
    for r in &rows {
        let one = r[0].clone();
        let keyed = KEYED.contains(&unmarked(&one)) && r.len() > 1;
        let name = if keyed { r[..2].join(" ") } else { one };
        let take = if keyed { 2 } else { 1 };
        if done.contains(&name) {
            continue;
        }
        let group: Vec<&Vec<String>> = rows.iter().filter(|x| x.len() >= take && x[..take] == r[..take]).collect();
        let inner: Vec<String> = group.iter().filter(|x| x.len() > take).map(|x| x[take..].join(" ")).collect();
        done.push(name.clone());
        let leaf = !keyed && (group.iter().all(|x| x.len() == 2) || name == "route-filter");
        if inner.is_empty() {
            out.push(format!("{ind}{name}{end}"));
        } else if leaf {
            out.extend(inner.iter().map(|x| format!("{ind}{name} {x}{end}")));
        } else {
            out.push(format!("{ind}{name} {{"));
            blocks(&inner.iter().map(String::as_str).collect::<Vec<_>>(), pad + 4, end, out);
            out.push(format!("{ind}}}"));
        }
    }
}

// ---- from the text to the device ----

#[derive(Default)]
struct Unit {
    ips: Vec<Net>,
    six: Vec<(usize, crate::six::Net6)>,
    tell: bool,
    vid: Option<u16>,
    desc: String,
    off: bool,
    bridged: bool,
    trunk: bool,
    members: Vec<(usize, String)>,
    no_ip: bool,
    from: Option<Ip>,
    to: Option<Ip>,
}
#[derive(Default)]
struct Port {
    line: usize,
    desc: String,
    /// The last word about on or off.
    on: Option<bool>,
    native: Option<u16>,
    tagging: bool,
    units: BTreeMap<u32, Unit>,
}
#[derive(Default)]
struct OspfIf {
    line: usize,
    area: u32,
    quiet: bool,
    off: bool,
    cost: Option<u16>,
    prio: Option<u8>,
}

/// What the text says, before it is a device.
#[derive(Default)]
struct Facts {
    ports: BTreeMap<String, Port>,
    ospf: Vec<(String, OspfIf)>,
}
impl Facts {
    fn unit(&mut self, p: &str, u: &str) -> &mut Unit {
        self.ports.entry(p.into()).or_default().units.entry(u.parse().unwrap_or(0)).or_default()
    }
    fn ospf(&mut self, n: &str, area: &str, line: usize) -> &mut OspfIf {
        let area = u32::from(area.parse::<Ip>().unwrap_or(Ip::UNSPECIFIED));
        let i = self.ospf.iter().position(|x| x.0 == n && x.1.area == area).unwrap_or_else(|| {
            self.ospf.push((n.into(), OspfIf { line, area, ..Default::default() }));
            self.ospf.len() - 1
        });
        &mut self.ospf[i].1
    }
}

type Bad = Vec<(usize, String)>;

/// A VLAN name that nobody chose.
fn neutral(name: &str, id: u16) -> String {
    if name == format!("vlan{id}") || name == format!("vlan-{id}") || id == 1 { vlan_name(id) } else { name.into() }
}

fn net(s: &str) -> Net {
    Net::parse(s).unwrap_or(Net::new(Ip::UNSPECIFIED, 0))
}

/// Gives an interface its addresses, or says why not.
fn addresses(n: &mut Device, i: usize, list: &[Net], line: usize, bad: &mut Bad) {
    for x in list {
        if !usable(x.ip) || !x.is_host() || x.len == 0 {
            bad.push((line, format!("{x} is not an address a device can have")));
        } else if let Some(o) = n.ifaces.iter().find(|f| f.ips.iter().any(|y| y.overlaps(*x) && !(f.name == n.ifaces[i].name && y.network() == x.network() && y.ip != x.ip))) {
            bad.push((line, format!("{x} overlaps with an address of {}", o.name)));
        } else {
            n.ifaces[i].ips.push(*x);
        }
    }
}

/// The same for IPv6.
fn addresses6(n: &mut Device, i: usize, u: &Unit, bad: &mut Bad) {
    for (k, x) in &u.six {
        if !crate::six::usable6(x.ip) || crate::six::is_local(x.ip) || x.len == 0 {
            bad.push((*k, format!("{x} is not an address a device can have")));
        } else if let Some(o) = n.ifaces.iter().enumerate().find(|(j, f)| *j != i && f.six.nets.iter().any(|y| y.overlaps(*x))) {
            bad.push((*k, format!("{x} overlaps with an address of {}", o.1.name)));
        } else {
            n.ifaces[i].six.nets.push(*x);
        }
    }
    if u.tell {
        n.ifaces[i].six.ra = Some(true);
    }
}

/// The device a text describes, and the statements that do not fit: number of the line, what is wrong.
pub(crate) fn settle(d: &Device, text: &[String]) -> (Device, Bad) {
    let mut n = d.bare();
    let mut bad: Bad = vec![];
    let mut f = Facts::default();
    let v = d.vendor;
    let iface = |s: &str| port_like(v, s);
    let table = grammar(v, d.kind, &iface, None);
    let mut rows: Vec<(usize, &'static str, Vec<String>)> = vec![];
    let asleep: Vec<&str> = text.iter().filter_map(|l| l.strip_prefix(ASLEEP)).collect();
    for (k, l) in text.iter().enumerate() {
        let l = l.strip_prefix(head(v)).unwrap_or(l);
        if apart(l).is_some() || asleep.iter().any(|p| under(l, p)) {
            continue;
        }
        match table.find(l) {
            Match::Ok(id, a) => rows.push((k, id, a)),
            _ => bad.push((k, "this statement is not simulated".into())),
        }
    }
    for (k, id, a) in &rows {
        let k = *k;
        match *id {
            "host" => n.hostname = a[0].clone(),
            "banner" => n.banner = unquote(&a[0]),
            "port" => drop_it(f.ports.entry(a[0].clone()).or_default(), k),
            "desc" => f.ports.entry(a[0].clone()).or_default().desc = unquote(&a[1]),
            "off" | "on" => f.ports.entry(a[0].clone()).or_default().on = Some(*id == "on"),
            "tagging" => f.ports.entry(a[0].clone()).or_default().tagging = true,
            "native" => f.ports.entry(a[0].clone()).or_default().native = a[1].parse().ok(),
            "unit" => drop_it(f.unit(&a[0], &a[1]), k),
            "u-desc" => f.unit(&a[0], &a[1]).desc = unquote(&a[2]),
            "u-from" => f.unit(&a[0], &a[1]).from = a[2].parse().ok(),
            "u-to" => f.unit(&a[0], &a[1]).to = a[2].parse().ok(),
            "u-off" => f.unit(&a[0], &a[1]).off = true,
            "u-no-ip" => f.unit(&a[0], &a[1]).no_ip = true,
            "u-vlan" => f.unit(&a[0], &a[1]).vid = a[2].parse().ok(),
            "u-plain" => f.unit(&a[0], &a[1]).vid = None,
            // A shared gateway stands behind the address, and says it with that.
            "u-addr" | "g-on" | "g-ip" | "g-prio" | "g-stay" => {
                let u = f.unit(&a[0], &a[1]);
                if !u.ips.contains(&net(&a[2])) {
                    u.ips.push(net(&a[2]));
                }
            }
            "u-six" => f.unit(&a[0], &a[1]).six.extend(crate::six::Net6::parse(&a[2]).map(|n| (k, n))),
            "u-tell" => f.unit(&a[0], &a[1]).tell = true,
            "u-sw" | "u-access" => f.unit(&a[0], &a[1]).bridged = true,
            "u-trunk" => {
                let u = f.unit(&a[0], &a[1]);
                (u.bridged, u.trunk) = (true, true);
            }
            "u-member" => {
                let u = f.unit(&a[0], &a[1]);
                u.bridged = true;
                u.members.push((k, a[2].clone()));
            }
            _ => {}
        }
        if let Some(p) = a.first().and_then(|x| f.ports.get_mut(x)).filter(|p| p.line == 0) {
            p.line = k;
        }
    }
    bundles(&mut n, &rows, &f, &mut bad);
    if v == Vendor::Juniper { junos(&mut n, &rows, f, &mut bad) } else { srl(&mut n, &rows, f, &mut bad) }
    crate::igp::settle_tree(&mut n, &rows, &mut bad);
    routes6(&mut n, &rows, &mut bad);
    if v == Vendor::Juniper {
        crate::tunnel::junos_read(&mut n, &rows, &behind, &mut bad);
    }
    crate::peers::read(&mut n, &rows, &behind, &mut bad);
    crate::igp::settle_multi(&mut n, &rows);
    filters(&mut n, &rows, &mut bad);
    crate::fence::read(&mut n, &rows, &behind, &mut bad);
    services(&mut n, &rows, &mut bad);
    bad.sort();
    (n, bad)
}

/// Routes, announcements and OSPFv3 of IPv6.
fn routes6(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], bad: &mut Bad) {
    use crate::six::*;
    let six = |s: &str| Net6::parse(s).unwrap_or(Net6::new(Ip6::UNSPECIFIED, 0));
    let mut list: Vec<(usize, Static6)> = vec![];
    let groups: Vec<(&String, Option<Ip6>)> = rows.iter().filter(|r| matches!(r.1, "g-via6" | "g-null")).map(|r| (&r.2[1], r.2.get(3).and_then(|x| x.parse().ok()))).collect();
    let name = |n: &Device, s: &String| behind(n, s).map(|i| n.ifaces[i].name.clone()).unwrap_or(s.clone());
    for (k, id, a) in rows {
        let mut push = |net, via, out| list.push((*k, Static6 { net, via, out, distance: 5 }));
        match *id {
            "s6-via" => push(six(&a[0]), a[1].parse().ok(), None),
            "s6-out" => push(six(&a[0]), None, Some(name(n, &a[1]))),
            "s6-null" => push(six(&a[0]), None, Some("discard".into())),
            "z6-group" if a[0] == "default" => {
                let mine: Vec<_> = groups.iter().filter(|g| *g.0 == a[2]).collect();
                if mine.is_empty() {
                    bad.push((*k, format!("next-hop-group {} is not defined", a[2])));
                }
                mine.iter().for_each(|g| push(six(&a[1]), g.1, g.1.is_none().then(|| "blackhole".into())));
            }
            "s6-at" | "s6-qpref" => {
                let (net, via): (Net6, Option<Ip6>) = (six(&a[0]), a[1].parse().ok());
                if !list.iter().any(|r| r.1.net == net && r.1.via == via) {
                    list.push((*k, Static6 { net, via, out: None, distance: 5 }));
                }
                let r = list.iter_mut().find(|r| r.1.net == net && r.1.via == via).unwrap();
                if *id == "s6-at" {
                    r.1.out = Some(name(n, &a[2]));
                } else {
                    r.1.distance = a[2].parse().unwrap_or(5);
                }
            }
            "o6-tell" => {
                if let Some(i) = behind(n, &a[0]) {
                    n.ifaces[i].six.ra = Some(true);
                }
            }
            "o-if" | "o-quiet" | "o-cost" | "o-rid" if n.vendor == Vendor::Nokia && a[0] == "default" && rows.iter().any(|r| r.1 == "o-three" && r.2[1] == a[1]) => {
                let o = n.ospf6.get_or_insert(Ospf6::new(1));
                if *id == "o-rid" {
                    o.id = a[2].parse().ok();
                } else if let Some(i) = behind(n, &a[3]) {
                    let s = &mut n.ifaces[i].six;
                    s.area = a[2].parse::<Ip>().ok().map(u32::from);
                    s.quiet |= *id == "o-quiet";
                    if *id == "o-cost" {
                        s.cost = a[4].parse().ok();
                    }
                }
            }
            "o6-if" | "o6-quiet" | "o6-cost" => {
                n.ospf6.get_or_insert(Ospf6::new(1));
                if let Some(i) = behind(n, &a[1]) {
                    let s = &mut n.ifaces[i].six;
                    s.area = a[0].parse::<Ip>().ok().map(u32::from);
                    s.quiet |= *id == "o6-quiet";
                    if *id == "o6-cost" {
                        s.cost = a[2].parse().ok();
                    }
                }
            }
            _ => {}
        }
    }
    let ways: Vec<(usize, String)> = rows.iter().filter(|r| r.1 == "o6-export" || r.1 == "o-export" && r.2.len() > 2 && is_three(rows, &r.2[1])).map(|r| (r.0, r.2.last().unwrap().clone())).collect();
    for (k, name) in ways {
        let Some(o) = &mut n.ospf6 else { continue };
        let own = |r: &&(usize, &'static str, Vec<String>)| ["p-", "pt-", "p6-", "pt6-", "y-"].iter().any(|x| r.1.starts_with(x)) && r.2.first() == Some(&name);
        if !rows.iter().any(|r| own(&r)) {
            bad.push((k, format!("policy {name} is not defined")));
        }
        // In the order of the text at Junos, by number at SR Linux; what stands outside of the terms comes last.
        let term = |r: &(usize, &'static str, Vec<String>)| if r.1.starts_with("p-") || r.1.starts_with("p6-") { String::new() } else { r.2.get(1).cloned().unwrap_or_default() };
        let mut terms: Vec<String> = vec![];
        rows.iter().filter(own).filter(|r| !r.1.starts_with("y-rest")).map(term).for_each(|t| if !terms.contains(&t) { terms.push(t) });
        terms.sort_by_key(|t| if n.vendor == Vendor::Nokia { t.parse::<u32>().unwrap_or(0) } else { t.is_empty() as u32 });
        let mut refused = false;
        for t in terms {
            let has = |w: &str| rows.iter().filter(own).any(|r| term(r) == t && r.1.split_once('-').is_some_and(|x| x.1 == w));
            let any = |p: &str| six(p).len == 0;
            let default = rows.iter().filter(own).any(|r| term(r) == t && (r.1.ends_with("6-filter") && any(r.2.last().unwrap()) || r.1 == "y-use" && rows.iter().any(|s| s.1 == "y6-set" && s.2[0] == r.2[2] && any(&s.2[1]))));
            let narrow = has("filter") || has("use");
            if has("reject") {
                refused |= default || !narrow && has("static");
            } else if has("accept") {
                let all = has("static") && !narrow;
                o.statics |= all;
                o.connected |= (has("direct") || has("local")) && !narrow;
                if !refused && (default || all && list.iter().any(|r| r.1.net.len == 0)) {
                    o.default = Some(false);
                }
            }
        }
    }
    if let Some(o) = &mut n.ospf6 {
        o.id = o.id.or(rows.iter().find(|r| r.1 == "rid" || r.1 == "ni-rid" && r.2[0] == "default").and_then(|r| r.2.last()?.parse().ok()));
    }
    for (_, _, a) in rows.iter().filter(|r| matches!(r.1, "s6-pref" | "z6-pref")) {
        let a = &a[a.len() - 2..];
        list.iter_mut().filter(|r| r.1.net == six(&a[0])).for_each(|r| r.1.distance = a[1].parse().unwrap_or(5));
    }
    for (k, r) in list {
        if r.net != r.net.network() {
            bad.push((k, format!("{} is an address, not a network: {}", r.net, r.net.network())));
        } else if !n.routes6.contains(&r) {
            n.routes6.push(r);
        }
    }
}

/// Is an instance of OSPF at SR Linux one for IPv6?
fn is_three(rows: &[(usize, &'static str, Vec<String>)], instance: &str) -> bool {
    rows.iter().any(|r| r.1 == "o-three" && r.2[1] == instance)
}

/// Filters and where they are used.
fn filters(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], bad: &mut Bad) {
    use crate::acl::*;
    #[derive(Default)]
    struct Term {
        src: Vec<Net>,
        dst: Vec<Net>,
        proto: Option<Proto>,
        sport: Vec<Ports>,
        dport: Vec<Ports>,
        act: Option<bool>,
        log: bool,
        line: usize,
    }
    let nokia = n.vendor == Vendor::Nokia;
    let mut all: Vec<((String, String), Term)> = vec![];
    let mut uses: Vec<(usize, String, bool, String)> = vec![];
    for (k, id, a) in rows.iter().filter(|r| r.1.starts_with("f-")) {
        match *id {
            "f-in" | "f-out" => uses.push((*k, format!("{}.{}", a[0], a[1]), *id == "f-in", a[2].clone())),
            "f-at-in" | "f-at-out" => uses.push((*k, a[0].clone(), *id == "f-at-in", a[1].clone())),
            _ => {
                let key = (a[0].clone(), a[1].clone());
                let i = all.iter().position(|t| t.0 == key).unwrap_or_else(|| {
                    all.push((key, Term { line: *k, ..Default::default() }));
                    all.len() - 1
                });
                let t = &mut all[i].1;
                match *id {
                    "f-src" => t.src.push(Net::new(net(&a[2]).network(), net(&a[2]).len)),
                    "f-dst" => t.dst.push(Net::new(net(&a[2]).network(), net(&a[2]).len)),
                    "f-icmp" => t.proto = Some(Proto::Icmp),
                    "f-tcp" => t.proto = Some(Proto::Tcp),
                    "f-udp" => t.proto = Some(Proto::Udp),
                    "f-gre" => t.proto = Some(Proto::Gre),
                    "f-esp" => t.proto = Some(Proto::Esp),
                    "f-sport" | "f-dport" => match ports(&a[2]) {
                        Some(p) => if *id == "f-sport" { t.sport.push(p) } else { t.dport.push(p) },
                        None => bad.push((*k, format!("{} is no port", a[2]))),
                    },
                    // Start and end of a range, on two lines.
                    "f-slow" | "f-shigh" | "f-dlow" | "f-dhigh" => {
                        let v = if id.starts_with("f-s") { &mut t.sport } else { &mut t.dport };
                        let Some(p) = port(&a[2]) else {
                            bad.push((*k, format!("{} is no port", a[2])));
                            continue;
                        };
                        if v.is_empty() {
                            v.push((0, 65535));
                        }
                        *(if id.ends_with("low") { &mut v[0].0 } else { &mut v[0].1 }) = p;
                    }
                    "f-log" => t.log = true,
                    "f-accept" => t.act = Some(true),
                    "f-drop" => t.act = Some(false),
                    _ => {}
                }
            }
        }
    }
    if nokia {
        // Entries are asked by number, whatever the order of the text.
        all.sort_by_key(|t| (t.0 .0.clone(), t.0 .1.parse::<u32>().unwrap_or(0)));
    }
    for ((name, term), t) in all {
        let list = n.acls.entry(name.clone()).or_default();
        // Junos accepts what a term matches when nothing is said.
        let Some(permit) = t.act.or((!nokia).then_some(true)) else {
            bad.push((t.line, format!("entry {term} of {name} has no action")));
            continue;
        };
        if !(t.sport.is_empty() && t.dport.is_empty() || matches!(t.proto, Some(Proto::Tcp | Proto::Udp))) {
            bad.push((t.line, format!("{term} of {name}: ports need the protocol tcp or udp")));
            continue;
        }
        let base = term.parse::<u32>().ok().filter(|x| list.rules.last().is_none_or(|l| l.seq < *x)).unwrap_or_else(|| list.rules.last().map(|l| l.seq / 10 * 10 + 10).unwrap_or(10));
        let one = |v: Vec<Net>| if v.is_empty() { vec![ANY] } else { v };
        let each = |v: &Vec<Ports>| if v.is_empty() { vec![None] } else { v.iter().map(|p| Some(*p)).collect() };
        let mut seq = base;
        for src in one(t.src) {
            for dst in one(t.dst.clone()) {
                for sport in each(&t.sport) {
                    for dport in each(&t.dport) {
                        list.rules.push(Rule { seq, permit, proto: t.proto.unwrap_or(Proto::Any), src, dst, sport, dport, log: t.log });
                        seq += 1;
                    }
                }
            }
        }
    }
    for (k, at, inbound, name) in uses {
        if !n.acls.contains_key(&name) {
            bad.push((k, format!("filter {name} is not defined")));
        }
        let Some(i) = behind(n, &at).filter(|i| !n.is_switchport(*i)) else {
            bad.push((k, format!("{at}: netzy filters only at interfaces with an address")));
            continue;
        };
        let f = &mut n.ifaces[i];
        *(if inbound { &mut f.acl_in } else { &mut f.acl_out }) = Some(name);
    }
}

/// Address pools, relays and translation.
fn services(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], bad: &mut Bad) {
    use crate::acl::*;
    use crate::services::*;
    let ip = |s: &str| s.parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
    let mut ranges: BTreeMap<(String, String), (Option<Ip>, Option<Ip>)> = BTreeMap::new();
    let mut servers: BTreeMap<String, Vec<Ip>> = BTreeMap::new();
    let mut active: BTreeMap<String, String> = BTreeMap::new();
    let mut every: Option<String> = None;
    let mut asks: Vec<(usize, String, String)> = vec![];
    // Rule set: where to; its rules in the order of the text: name, from, to, what, hide.
    type Part = (String, Vec<Net>, Vec<Net>, Option<Proto>, Option<bool>, Option<Ports>);
    let mut sets: Vec<(usize, String, Option<String>, Vec<Part>)> = vec![];
    let known = |n: &Device, name: &str| behind(n, name).filter(|i| !n.is_switchport(*i));
    for (k, id, a) in rows.iter().filter(|r| r.1.starts_with("x-")) {
        let k = *k;
        match *id {
            "x-serve" => match known(n, &a[1]) {
                Some(i) => n.ifaces[i].serve = true,
                None => bad.push((k, format!("{}: this device has no such interface with an address", a[1]))),
            },
            "x-net" => {
                let x = net(&a[1]);
                n.pools.entry(a[0].clone()).or_default().net = Some(Net::new(x.network(), x.len));
            }
            "x-low" => ranges.entry((a[0].clone(), a[1].clone())).or_default().0 = Some(ip(&a[2])),
            "x-high" => ranges.entry((a[0].clone(), a[1].clone())).or_default().1 = Some(ip(&a[2])),
            "x-gw" => n.pools.entry(a[0].clone()).or_default().gateway = Some(ip(&a[1])),
            "x-dns" => n.pools.entry(a[0].clone()).or_default().dns.push(ip(&a[1])),
            "x-server" => servers.entry(a[0].clone()).or_default().push(ip(&a[1])),
            "x-active" => drop_it(active.insert(a[0].clone(), a[1].clone()), 0),
            "x-active-all" => every = Some(a[0].clone()),
            "x-relay" => asks.push((k, a[0].clone(), a[1].clone())),
            "x-at" => {
                if let Some(i) = known(n, &format!("{}.{}", a[0], a[1])) {
                    n.ifaces[i].relay.push(ip(&a[2]));
                }
            }
            _ => {
                let at = sets.iter().position(|s| s.1 == a[0]).unwrap_or_else(|| {
                    sets.push((k, a[0].clone(), None, vec![]));
                    sets.len() - 1
                });
                let set = &mut sets[at];
                match *id {
                    "x-from" => {}
                    "x-to" => set.2 = Some(a[1].clone()),
                    _ => {
                        let r = set.3.iter().position(|r| r.0 == a[1]).unwrap_or_else(|| {
                            set.3.push((a[1].clone(), vec![], vec![], None, None, None));
                            set.3.len() - 1
                        });
                        let r = &mut set.3[r];
                        match *id {
                            "x-src" => r.1.push(Net::new(net(&a[2]).network(), net(&a[2]).len)),
                            "x-dst" => r.2.push(Net::new(net(&a[2]).network(), net(&a[2]).len)),
                            "x-icmp" => r.3 = Some(Proto::Icmp),
                            "x-tcp" => r.3 = Some(Proto::Tcp),
                            "x-udp" => r.3 = Some(Proto::Udp),
                            "x-dport" => r.5 = ports(&a[2]),
                            "x-hide" => r.4 = Some(true),
                            _ => r.4 = Some(false),
                        }
                    }
                }
            }
        }
    }
    for ((pool, _), r) in ranges {
        if let (Some(p), (Some(a), Some(b))) = (n.pools.get_mut(&pool), r) {
            p.ranges.push((a, b));
        }
    }
    n.dhcp_on = n.ifaces.iter().any(|f| f.serve) && !n.pools.is_empty();
    for (k, group, name) in asks {
        let list = active.get(&group).or(every.as_ref()).and_then(|g| servers.get(g)).cloned();
        match (known(n, &name), list) {
            (Some(i), Some(l)) => n.ifaces[i].relay = l,
            (None, _) => bad.push((k, format!("{name}: this device has no such interface with an address"))),
            (_, None) => bad.push((k, format!("DHCP relay group {group} has no active-server-group"))),
        }
    }
    for (k, name, to, parts) in sets {
        let Some(out) = to.as_ref().and_then(|t| known(n, t)) else {
            bad.push((k, format!("NAT rule-set {name}: netzy needs \"to interface\" with an interface of this device")));
            continue;
        };
        let mut list = Acl::default();
        for (rule, src, dst, proto, hide, dport) in parts {
            let Some(permit) = hide else {
                bad.push((k, format!("NAT rule {rule} says nothing about what to do (then source-nat)")));
                continue;
            };
            let one = |v: Vec<Net>| if v.is_empty() { vec![ANY] } else { v };
            for s in one(src) {
                for d in one(dst.clone()) {
                    let seq = rule.trim_start_matches(|c: char| !c.is_ascii_digit()).parse::<u32>().ok().filter(|x| list.rules.last().is_none_or(|l| l.seq < *x)).unwrap_or_else(|| list.rules.last().map(|l| l.seq / 10 * 10 + 10).unwrap_or(10));
                    list.rules.push(Rule { seq, permit, proto: proto.unwrap_or(Proto::Any), src: s, dst: d, sport: None, dport, log: false });
                }
            }
        }
        list.basic = list.rules.iter().all(|r| r.dst.len == 0 && r.proto == Proto::Any);
        let mut own = name.clone();
        if n.acls.get(&own).is_some_and(|a| a.rules != list.rules) {
            own += "-nat";
        }
        n.acls.entry(own.clone()).or_insert(list);
        let out = n.ifaces[out].name.clone();
        n.nat.push(Nat { list: own, out, map: String::new() });
    }
}

fn drop_it<T>(_: T, _: usize) {}

/// Several cables as one: ae1 at Juniper, lag1 at Nokia.
fn bundles(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], f: &Facts, bad: &mut Bad) {
    use crate::lag::*;
    let word = n.vendor.lags()[0];
    let number = |s: &str| s.strip_prefix(word).and_then(|x| x.parse::<u16>().ok());
    let mut all: Vec<u16> = f.ports.keys().filter_map(|p| number(p)).collect();
    all.sort();
    let how = |k: u16| {
        let said = |id: &str| rows.iter().any(|r| r.1 == id && number(&r.2[0]) == Some(k));
        if said("k-passive") { Bond::Passive } else if said("k-active") { Bond::Active } else { Bond::On }
    };
    for k in &all {
        let i = n.ensure_iface(&n.vendor.lag_name(*k, false));
        n.ifaces[i].mode = Mode::Routed;
        n.ifaces[i].bundle = Some((*k, how(*k)));
    }
    for (line, _, a) in rows.iter().filter(|r| r.1 == "k-in") {
        let Some(k) = number(&a[1]).filter(|k| all.contains(k)) else {
            bad.push((*line, format!("{} is not configured under interface", a[1])));
            continue;
        };
        if let Some(i) = n.iface(&a[0]).filter(|i| *i < n.ports) {
            n.ifaces[i].bundle = Some((k, how(k)));
        }
    }
}

/// The interface behind a name in the text: `ge-0/0/0.0` is the port itself.
pub(crate) fn behind(n: &Device, name: &str) -> Option<usize> {
    n.iface(name).or_else(|| n.iface(name.strip_suffix(".0")?))
}

fn physical(n: &mut Device, name: &str, p: &Port, bad: &mut Bad) -> Option<usize> {
    let i = n.ifaces.iter().position(|f| matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && f.name == name);
    match i {
        Some(i) => {
            n.ifaces[i].desc = p.desc.clone();
            if let Some(on) = p.on {
                n.ifaces[i].shutdown = !on;
            }
        }
        None if matches!(name, "me0" | "em0" | "fxp0" | "vme" | "mgmt0") => {}
        None => bad.push((p.line, format!("{name}: this device has no such interface"))),
    }
    i
}

/// Routed units of a port: the port itself, or a subinterface for every VLAN tag.
fn routed(n: &mut Device, i: usize, name: &str, p: &Port, bad: &mut Bad) {
    for (u, x) in &p.units {
        if x.bridged {
            continue;
        }
        let at = match x.vid {
            Some(vid) => {
                if !p.tagging {
                    bad.push((p.line, format!("{name}.{u}: a VLAN tag needs vlan-tagging on {name}")));
                    continue;
                }
                let mut f = n.blank(format!("{name}.{u}"), PortKind::Sub { parent: i });
                f.mac = n.ifaces[i].mac;
                f.tag = Some((vid, false));
                n.ifaces.push(f);
                n.ifaces.len() - 1
            }
            None if *u == 0 => i,
            None => {
                bad.push((p.line, format!("{name}.{u}: only unit 0 works without a VLAN tag")));
                continue;
            }
        };
        if at != i || !x.desc.is_empty() {
            n.ifaces[at].desc = x.desc.clone();
        }
        n.ifaces[at].shutdown |= x.off;
        if !x.no_ip {
            addresses(n, at, &x.ips, p.line, bad);
        }
        addresses6(n, at, x, bad);
    }
}

fn ospf_ifs(n: &mut Device, f: Facts, bad: &mut Bad) {
    for (name, x) in f.ospf {
        let Some(i) = behind(n, &name) else {
            // Junos keeps silent about an interface that does not exist (yet).
            if n.vendor == Vendor::Nokia {
                bad.push((x.line, format!("OSPF: {name} is not an interface of this network instance")));
            }
            continue;
        };
        if x.off {
            continue;
        }
        let g = &mut n.ifaces[i];
        g.ospf_area = Some(x.area);
        g.ospf_passive = x.quiet.then_some(true);
        g.ospf_cost = x.cost;
        g.ospf_prio = x.prio;
    }
}

fn junos(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], mut f: Facts, bad: &mut Bad) {
    // VLANs first: ports name them.
    let mut vlans: BTreeMap<String, (Option<u16>, Option<String>)> = BTreeMap::new();
    if n.kind.switches() {
        vlans.insert("default".into(), (Some(1), None));
    }
    let mut stp: Option<&'static str> = None;
    let (mut every, mut named, mut edge) = (false, vec![], vec![]);
    let (mut exports, mut rid) = (vec![], None);
    // Policy, term: protocols, filters, accepted.
    let mut policy: Vec<((String, String), (Vec<&str>, Vec<Net>, Option<bool>))> = vec![];
    let mut pref: BTreeMap<Net, u8> = BTreeMap::new();
    let mut routes: Vec<(usize, Net, Option<Ip>, Option<String>, Option<u8>)> = vec![];
    for (k, id, a) in rows {
        let k = *k;
        let mut term = |t: &str| -> usize {
            let key = (a[0].clone(), t.to_string());
            policy.iter().position(|x| x.0 == key).unwrap_or_else(|| {
                policy.push((key, (vec![], vec![], None)));
                policy.len() - 1
            })
        };
        match *id {
            "vlan" => drop_it(vlans.entry(a[0].clone()).or_default(), 0),
            "v-id" => vlans.entry(a[0].clone()).or_default().0 = a[1].parse().ok(),
            "v-l3" => vlans.entry(a[0].clone()).or_default().1 = Some(a[1].clone()),
            "v-desc" => drop_it(vlans.entry(a[0].clone()).or_default(), 0),
            "rid" => rid = a[0].parse().ok(),
            "r-via" => routes.push((k, net(&a[0]), a[1].parse().ok(), None, None)),
            "r-out" => routes.push((k, net(&a[0]), None, Some(a[1].clone()), None)),
            "r-null" => routes.push((k, net(&a[0]), None, Some("discard".into()), None)),
            "r-pref" => drop_it(pref.insert(net(&a[0]), a[1].parse().unwrap_or(5)), 0),
            "r-qpref" => routes.push((k, net(&a[0]), a[1].parse().ok(), None, a[2].parse().ok())),
            "o-if" => drop_it(f.ospf(&a[1], &a[0], k), 0),
            "o-quiet" => f.ospf(&a[1], &a[0], k).quiet = true,
            "o-off" => f.ospf(&a[1], &a[0], k).off = true,
            "o-cost" => f.ospf(&a[1], &a[0], k).cost = a[2].parse().ok(),
            "o-prio" => f.ospf(&a[1], &a[0], k).prio = a[2].parse().ok(),
            "o-export" => exports.push((k, a[0].clone())),
            "s-prio" => {
                let p = match a[0].strip_suffix('k') {
                    Some(x) => x.parse::<u32>().ok().map(|x| x * 1024),
                    None => a[0].parse().ok(),
                };
                match p.filter(|p| p % 4096 == 0 && *p <= 61440) {
                    Some(p) => drop_it(n.stp.prio.insert(0, p as u16), 0),
                    None => bad.push((k, "bridge-priority is 0, 4k, 8k ... 60k".into())),
                }
            }
            "s-if" | "s-edge" | "s-cost" | "s-port" => {
                let name = a[0].strip_suffix(".0").unwrap_or(&a[0]).to_string();
                if name == "all" {
                    every = true;
                } else {
                    match n.ifaces.iter_mut().find(|f| f.name == name) {
                        Some(g) => match *id {
                            "s-cost" => g.stp_cost = a[1].parse().ok(),
                            "s-port" => g.stp_prio = a[1].parse().ok(),
                            _ => {}
                        },
                        None => bad.push((k, format!("{name}: this device has no such interface"))),
                    }
                }
                if *id == "s-edge" {
                    edge.push(name.clone());
                }
                named.push(name);
            }
            "p-static" | "p-direct" | "p-filter" | "p-accept" | "p-reject" | "pt-static" | "pt-direct" | "pt-filter" | "pt-accept" | "pt-reject" => {
                let inside = id.starts_with("pt");
                let i = term(if inside { &a[1] } else { "" });
                let x = &mut policy[i].1;
                match id.split_once('-').unwrap().1 {
                    "filter" => x.1.push(net(&a[1 + inside as usize])),
                    "accept" => x.2 = Some(true),
                    "reject" => x.2 = Some(false),
                    p => x.0.push(p),
                }
            }
            _ => {}
        }
        if id.starts_with("s-") {
            stp = Some(if stp == Some("mstp") || *id == "s-mstp" { "mstp" } else { "rstp" });
        }
    }
    for (name, (id, _)) in &vlans {
        if let Some(id) = id {
            n.vlans.insert(*id, neutral(name, *id));
        }
    }
    let member = |m: &str| -> Option<Vec<u16>> {
        if m == "all" {
            return Some(vec![]);
        }
        if let Some((id, _)) = vlans.get(m) {
            return id.map(|x| vec![x]);
        }
        let v: Vec<u16> = Vlans::parse(m)?.iter().filter(|v| n.vlans.contains_key(v)).collect();
        (!v.is_empty()).then_some(v)
    };
    let mut set: Vec<(usize, Mode, u16, u16, Vlans)> = vec![];
    for (name, p) in &f.ports {
        let Some(u) = p.units.values().find(|u| u.bridged) else { continue };
        let Some(i) = n.iface(name) else { continue };
        let mut allowed = Vlans::none();
        let mut access = 1;
        for (k, m) in &u.members {
            match member(m) {
                Some(v) if v.is_empty() => allowed = Vlans::all(),
                Some(v) => v.iter().for_each(|v| {
                    allowed.set(*v, true);
                    access = *v;
                }),
                None => bad.push((*k, format!("{name}: VLAN {m} is not configured"))),
            }
        }
        if u.trunk {
            if let Some(x) = p.native {
                allowed.set(x, true);
            } else if allowed != Vlans::all() {
                // Frames without a tag are not taken.
            }
            set.push((i, Mode::Trunk, 1, p.native.unwrap_or(1), allowed));
        } else {
            set.push((i, Mode::Access, access, 1, Vlans::all()));
        }
        if !u.ips.is_empty() {
            bad.push((p.line, format!("{name}: a port has family inet or family ethernet-switching, not both")));
        }
    }
    for (i, mode, access, native, allowed) in set {
        let g = &mut n.ifaces[i];
        (g.mode, g.access, g.native, g.allowed) = (mode, access, native, allowed);
    }
    let ports = std::mem::take(&mut f.ports);
    for (name, p) in &ports {
        match name.as_str() {
            "irb" => {
                for (u, x) in &p.units {
                    let Some(id) = vlans.values().find(|v| v.1.as_deref() == Some(&format!("irb.{u}"))).and_then(|v| v.0) else { continue };
                    let mut g = n.blank(format!("irb.{u}"), PortKind::Svi(id));
                    (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                    n.ifaces.push(g);
                    addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad);
                    addresses6(n, n.ifaces.len() - 1, x, bad);
                }
            }
            "gr-0/0/0" => {
                for (u, x) in &p.units {
                    let mut g = n.blank(format!("{name}.{u}"), PortKind::Tunnel(*u));
                    (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                    g.tunnel = Some(crate::tunnel::Tunnel { from: x.from.map(crate::tunnel::From::Ip), to: x.to, gre: Some(true), guard: None });
                    n.ifaces.push(g);
                    addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad);
                    addresses6(n, n.ifaces.len() - 1, x, bad);
                }
            }
            "st0" => {
                for (u, x) in &p.units {
                    let mut k = *u;
                    while n.ifaces.iter().any(|f| f.kind == PortKind::Tunnel(k)) || ports.get("gr-0/0/0").is_some_and(|g| g.units.contains_key(&k)) {
                        k += 100;
                    }
                    let mut g = n.blank(format!("{name}.{u}"), PortKind::Tunnel(k));
                    (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                    // The end of a tunnel comes with the VPN that is bound to it.
                    g.tunnel = Some(crate::tunnel::Tunnel { gre: Some(false), ..Default::default() });
                    n.ifaces.push(g);
                    addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad);
                    addresses6(n, n.ifaces.len() - 1, x, bad);
                }
            }
            "lo0" => {
                for (u, x) in &p.units {
                    let mut g = n.blank(format!("lo0.{u}"), PortKind::Loopback);
                    (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                    n.ifaces.push(g);
                    addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad);
                    addresses6(n, n.ifaces.len() - 1, x, bad);
                }
            }
            _ => {
                if let Some(i) = physical(n, name, p, bad) {
                    routed(n, i, name, p, bad);
                    n.ifaces[i].shutdown |= p.units.get(&0).is_some_and(|u| u.bridged && u.off);
                }
            }
        }
    }
    if let Some(mode) = stp.filter(|_| every || !named.is_empty()) {
        n.stp.off = Vlans::none();
        n.stp.mode = mode;
        n.ifaces.iter_mut().for_each(|g| g.edge = edge.iter().any(|e| *e == g.name || e == "all" && g.kind == PortKind::Physical));
    }
    // A qualified next hop appears twice, once with and once without its preference.
    let own: Vec<(Net, Option<Ip>)> = routes.iter().filter(|r| r.4.is_some()).map(|r| (r.1, r.2)).collect();
    for (k, to, via, out, q) in routes {
        if q.is_none() && own.contains(&(to, via)) {
            continue;
        }
        if to.network() != to.ip {
            bad.push((k, format!("{to} is an address, not a network: {}/{}", to.network(), to.len)));
            continue;
        }
        let out = out.map(|o| behind(n, &o).map(|i| n.ifaces[i].name.clone()).unwrap_or(o));
        n.routes.push(Static { net: to, via, out, distance: q.or(pref.get(&to).copied()).unwrap_or(5), name: String::new() });
    }
    if !f.ospf.is_empty() {
        let mut o = crate::proto::Ospf::new(1);
        o.id = rid;
        for (k, name) in exports {
            let terms: Vec<_> = policy.iter().filter(|p| p.0 .0 == name).collect();
            if terms.is_empty() {
                bad.push((k, format!("policy {name} is not defined")));
            }
            let mut no_default = false;
            for (_, (from, filter, accept)) in terms {
                let default = filter.iter().any(|x| x.len == 0);
                match accept {
                    Some(false) => no_default |= default,
                    Some(true) => {
                        o.statics |= from.contains(&"static") && filter.is_empty();
                        o.connected |= from.contains(&"direct");
                        if !no_default && (default || from.contains(&"static") && filter.is_empty() && n.routes.iter().any(|r| r.net.len == 0)) {
                            o.default = Some(false);
                        }
                    }
                    None => {}
                }
            }
        }
        n.ospf = Some(o);
        ospf_ifs(n, f, bad);
    }
}

#[derive(Default)]
struct Instance {
    kind: &'static str,
    off: bool,
    desc: String,
    ifs: Vec<(usize, String)>,
}

fn srl(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], mut f: Facts, bad: &mut Bad) {
    let mut inst: BTreeMap<String, Instance> = BTreeMap::new();
    let mut groups: BTreeMap<String, Vec<Option<Ip>>> = BTreeMap::new();
    let mut routes: Vec<(usize, Net, String)> = vec![];
    let (mut pref, mut dead): (BTreeMap<Net, u8>, Vec<Net>) = Default::default();
    let mut ospf = crate::proto::Ospf::new(1);
    let mut on = false;
    let mut rid = None;
    // Instances of OSPFv3 are read with the rest of IPv6.
    let three: Vec<&String> = rows.iter().filter(|r| r.1 == "o-three").map(|r| &r.2[1]).collect();
    for (k, id, a) in rows.iter().filter(|r| !(r.1.starts_with("o-") && r.2.len() > 1 && three.contains(&&r.2[1]))) {
        let k = *k;
        let main = a.first().is_some_and(|x| x == "default");
        if (id.starts_with("ni") || id.starts_with("r-") || id.starts_with("g-") || id.starts_with('o')) && !matches!(*id, "on" | "off") {
            let x = inst.entry(a[0].clone()).or_default();
            match *id {
                "ni-mac" => x.kind = "mac",
                "ni-vrf" => {
                    x.kind = "vrf";
                    bad.push((k, "of the routed instances only default is simulated".into()));
                }
                "ni-off" => x.off = true,
                "ni-desc" => x.desc = unquote(&a[1]),
                "ni-if" => x.ifs.push((k, a[1].clone())),
                _ => {}
            }
        }
        match *id {
            _ if !main => {}
            "ni-rid" => rid = a[1].parse().ok(),
            "r-group" => routes.push((k, net(&a[1]), a[2].clone())),
            "r-pref" => drop_it(pref.insert(net(&a[1]), a[2].parse().unwrap_or(5)), 0),
            "r-off" => dead.push(net(&a[1])),
            "g-null" => groups.entry(a[1].clone()).or_default().push(None),
            "g-via" => groups.entry(a[1].clone()).or_default().push(a[3].parse().ok()),
            "o-on" => on = true,
            "o-rid" => ospf.id = a[2].parse().ok(),
            "o-if" => drop_it(f.ospf(&a[3], &a[2], k), 0),
            "o-quiet" => f.ospf(&a[3], &a[2], k).quiet = true,
            "o-cost" => f.ospf(&a[3], &a[2], k).cost = a[4].parse().ok(),
            "o-prio" => f.ospf(&a[3], &a[2], k).prio = a[4].parse().ok(),
            _ => {}
        }
    }
    let ports = std::mem::take(&mut f.ports);
    let find = |u: &str| {
        let (p, k) = u.rsplit_once('.')?;
        let p = ports.get(p)?;
        Some((p, p.units.get(&k.parse().ok()?)?))
    };
    // Every mac-vrf is a VLAN here. Its number: the tag its ports use, else the one in its name, else a free one.
    let mut bridges: Vec<(u16, &String)> = vec![];
    for (name, x) in inst.iter().filter(|x| x.1.kind == "mac" && !x.1.off) {
        let mut tags: Vec<u16> = x.ifs.iter().filter_map(|(_, u)| find(u)?.1.vid).collect();
        tags.dedup();
        if tags.len() > 1 {
            bad.push((x.ifs[0].0, format!("{name}: netzy needs the same VLAN tag on all ports of a mac-vrf")));
        }
        let own = crate::export::number(name).and_then(|x| u16::try_from(x).ok()).filter(|x| (1..4095).contains(x));
        let taken = |v: u16| bridges.iter().any(|b| b.0 == v);
        let id = tags.first().copied().or(own).filter(|v| !taken(*v)).or_else(|| (3000..4094).find(|v| !taken(*v))).unwrap_or(1);
        n.vlans.insert(id, if x.desc.is_empty() { neutral(name, id) } else { x.desc.replace(' ', "-") });
        bridges.push((id, name));
    }
    let home = |u: &str| inst.iter().find(|x| x.1.ifs.iter().any(|y| y.1 == u)).map(|x| x.0.as_str());
    for (name, x) in &inst {
        for (k, u) in &x.ifs {
            if find(u).is_none() {
                bad.push((*k, format!("{name}: {u} is not configured under interface")));
            }
        }
    }
    let main = |u: &str| home(u) == Some("default");
    let mut later: Vec<(String, Port)> = vec![];
    for (name, p) in &ports {
        if name.starts_with("irb") {
            for (u, x) in &p.units {
                let full = format!("{name}.{u}");
                let vlan = inst.iter().filter(|i| i.1.kind == "mac").find(|i| i.1.ifs.iter().any(|y| y.1 == full)).and_then(|i| bridges.iter().find(|b| b.1 == i.0)).map(|b| b.0);
                let Some(id) = vlan else { continue };
                let routes = inst.get("default").is_some_and(|i| i.ifs.iter().any(|y| y.1 == full));
                let mut g = n.blank(full, PortKind::Svi(id));
                (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                n.ifaces.push(g);
                if routes && !x.no_ip {
                    addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad)
                }
                if routes {
                    addresses6(n, n.ifaces.len() - 1, x, bad);
                }
            }
            continue;
        }
        if name.starts_with("lo") || name == "system0" {
            for (u, x) in p.units.iter().filter(|(u, _)| main(&format!("{name}.{u}"))) {
                let mut g = n.blank(if *u == 0 { name.clone() } else { format!("{name}.{u}") }, PortKind::Loopback);
                (g.desc, g.shutdown) = (x.desc.clone(), x.off || p.on == Some(false));
                n.ifaces.push(g);
                addresses(n, n.ifaces.len() - 1, &x.ips, p.line, bad);
                addresses6(n, n.ifaces.len() - 1, x, bad);
            }
            continue;
        }
        let Some(i) = physical(n, name, p, bad) else { continue };
        let units: Vec<(u16, Option<u16>)> = p
            .units
            .iter()
            .filter(|(_, x)| x.bridged && !x.off)
            .filter_map(|(u, x)| {
                let b = home(&format!("{name}.{u}"))?;
                Some((bridges.iter().find(|b2| b2.1 == b)?.0, x.vid))
            })
            .collect();
        if p.units.values().any(|x| x.vid.is_some()) && !p.tagging {
            bad.push((p.line, format!("{name}: a VLAN tag needs vlan-tagging true")));
        }
        if !units.is_empty() {
            let plain: Vec<u16> = units.iter().filter(|x| x.1.is_none()).map(|x| x.0).collect();
            if plain.len() > 1 {
                bad.push((p.line, format!("{name}: only one subinterface can be untagged")));
            }
            let g = &mut n.ifaces[i];
            if units.len() == 1 && plain.len() == 1 && !p.tagging {
                (g.mode, g.access) = (Mode::Access, plain[0]);
            } else {
                g.mode = Mode::Trunk;
                g.native = plain.first().copied().unwrap_or(1);
                g.allowed = Vlans::none();
                units.iter().for_each(|x| g.allowed.set(x.0, true));
            }
            continue;
        }
        // Addresses work only inside the network instance.
        let mut q = Port { line: p.line, tagging: p.tagging, ..Default::default() };
        for (u, x) in p.units.iter().filter(|(u, x)| !x.bridged && main(&format!("{name}.{u}"))) {
            q.units.insert(*u, Unit { ips: x.ips.clone(), six: x.six.clone(), tell: x.tell, vid: x.vid, desc: x.desc.clone(), off: x.off, no_ip: x.no_ip, ..Default::default() });
        }
        later.push((name.clone(), q));
    }
    for (name, q) in later {
        if let Some(i) = n.iface(&name) {
            routed(n, i, &name, &q, bad);
        }
    }
    for (k, to, g) in routes {
        let Some(hops) = groups.get(&g) else {
            bad.push((k, format!("next-hop-group {g} is not defined")));
            continue;
        };
        if to.network() != to.ip {
            bad.push((k, format!("{to} is an address, not a network: {}/{}", to.network(), to.len)));
            continue;
        }
        for h in hops.iter().filter(|_| !dead.contains(&to)) {
            n.routes.push(Static { net: to, via: *h, out: h.is_none().then(|| "blackhole".into()), distance: pref.get(&to).copied().unwrap_or(5), name: String::new() });
        }
    }
    if on {
        ospf.id = ospf.id.or(rid);
        for (k, _, a) in rows.iter().filter(|r| r.1 == "o-export" && r.2[0] == "default" && !is_three(&rows, &r.2[1])) {
            let of = |r: &&(usize, &'static str, Vec<String>)| r.1.starts_with("y-") && r.2[0] == a[2];
            if !rows.iter().any(|r| of(&r)) {
                bad.push((*k, format!("policy {} is not defined", a[2])));
            }
            let mut steps: Vec<&String> = rows.iter().filter(of).filter_map(|r| r.2.get(1)).collect();
            steps.sort_by_key(|x| x.parse::<u32>().unwrap_or(0));
            steps.dedup();
            let mut refused = false;
            for st in steps {
                let has = |id: &str| rows.iter().filter(of).any(|r| r.1 == id && r.2.get(1) == Some(st));
                let sets: Vec<&String> = rows.iter().filter(of).filter(|r| r.1 == "y-use" && r.2[1] == *st).map(|r| &r.2[2]).collect();
                let default = rows.iter().any(|r| r.1 == "y-set" && sets.contains(&&r.2[0]) && net(&r.2[1]).len == 0);
                if has("y-reject") {
                    refused |= default;
                } else if has("y-accept") {
                    let all = sets.is_empty() && has("y-static");
                    ospf.statics |= all;
                    ospf.connected |= has("y-local");
                    if !refused && (default || all && n.routes.iter().any(|r| r.net.len == 0)) {
                        ospf.default = Some(false);
                    }
                }
            }
        }
        n.ospf = Some(ospf);
        ospf_ifs(n, f, bad);
    }
}

// ---- the command line ----

// U operational mode, C configuration mode (candidate at Nokia).
static JUNOS_CLI: &[Cmd] = crate::commands! {
    "U" "" "configure" "conf"
    "U" "" "configure exclusive" "conf"
    "U" "" "configure private" "conf"
    "U" "" "exit" "leave"
    "U" "" "quit" "leave"
    "U" "" "cli" "nothing"
    "U" "" "set cli screen-length <0-1000>" "cli"
    "U" "" "set cli screen-width <0-1000>" "cli"
    "U" "" "ping A.B.C.D" "ping"
    "U" "" "ping A.B.C.D count <1-1000>" "ping"
    "U" "" "ping A.B.C.D rapid" "ping"
    "U" "" "traceroute A.B.C.D" "trace"
    "U" "" "request system reboot" "reboot"
    "U" "" "request system zeroize" "zeroize"
    "U" "" "clear arp" "clear-arp"
    "U" "sl" "clear ethernet-switching table" "clear-mac"
    "U" "" "clear interfaces statistics all" "clear-count"
    "U" "" "show version" "sh-ver"
    "U" "" "show system uptime" "sh-up"
    "U" "" "show system commit" "sh-commit"
    "U" "" "show cli history" "sh-hist"
    "U" "" "show configuration" "sh-conf"
    "U" "" "show configuration LINE" "sh-conf"
    "U" "" "show interfaces terse" "sh-terse"
    "U" "" "show interfaces descriptions" "sh-desc"
    "U" "" "show interfaces" "sh-int"
    "U" "" "show interfaces IFACE" "sh-int"
    "U" "" "show arp" "sh-arp"
    "U" "" "show arp no-resolve" "sh-arp"
    "U" "" "ping X:X::X" "s6-ping"
    "U" "" "ping X:X::X count <1-1000>" "s6-ping"
    "U" "" "ping inet6 X:X::X" "s6-ping"
    "U" "" "traceroute X:X::X" "s6-trace"
    "U" "" "show route table inet6.0" "s6-route"
    "U" "" "show ipv6 neighbors" "s6-near"
    "U" "" "show interfaces terse inet6" "s6-brief"
    "U" "rl" "show ospf3 neighbor" "s6-ospf-near"
    "U" "" "show route" "sh-route"
    "U" "" "show route A.B.C.D" "sh-route-to"
    "U" "" "show route PREFIX" "sh-route-to"
    "U" "" "show route protocol static" "sh-route-static"
    "U" "" "show route protocol direct" "sh-route-direct"
    "U" "" "show route protocol ospf" "sh-route-ospf"
    "U" "rl" "show route protocol rip" "sh-route-rip"
    "U" "rl" "show route protocol isis" "sh-route-isis"
    "U" "rl" "show rip neighbor" "gs-near-rip"
    "U" "rl" "show isis adjacency" "gs-near-isis"
    "U" "rl" "show isis interface" "gs-if-isis"
    "U" "rl" "show isis database" "gs-base-isis"
    "U" "" "show lldp neighbors" "sh-lldp"
    "U" "sl" "show vlans" "sh-vlan"
    "U" "sl" "show vlans WORD" "sh-vlan"
    "U" "sl" "show ethernet-switching table" "sh-mac"
    "U" "sl" "show ethernet-switching interface" "sh-eth"
    "U" "sl" "show spanning-tree interface" "sh-stp-if"
    "U" "sl" "show spanning-tree bridge" "sh-stp-br"
    "U" "" "show lacp interfaces" "ld-show"
    "U" "rl" "show security ike security-associations" "vs-ike"
    "U" "rl" "show security ipsec security-associations" "vs-esp"
    "U" "rl" "show bgp summary" "pb-sum"
    "U" "rl" "show vrrp" "pv-show"
    "U" "rl" "show route protocol bgp" "sh-route-bgp"
    "U" "rl" "show ospf neighbor" "sh-ospf-nei"
    "U" "rl" "show ospf interface" "sh-ospf-if"
    "U" "rl" "show ospf overview" "sh-ospf"
    "U" "rl" "show ospf database" "later"
    "U" "" "show dhcp server binding" "sv-show-lease"
    "U" "" "clear dhcp server binding all" "sv-clear-lease"
    "U" "rl" "show security nat source summary" "sv-show-nat"
    "U" "rl" "show security flow session" "sv-show-nat"
    "U" "rl" "clear security flow session all" "sv-clear-nat"
    "U" "" "show log messages" "sh-log"
    "U" "" "show chassis hardware" "later"
    "U" "" "monitor interface traffic" "later"

    "C" "" "set LINE" "set"
    "C" "" "delete" "delete"
    "C" "" "delete LINE" "delete"
    "C" "" "edit LINE" "edit"
    "C" "" "up" "up"
    "C" "" "top" "top"
    "C" "" "exit" "exit"
    "C" "" "exit configuration-mode" "end"
    "C" "" "quit" "exit"
    "C" "" "quit configuration-mode" "end"
    "C" "" "show" "show"
    "C" "" "show LINE" "show"
    "C" "" "commit" "commit"
    "C" "" "commit check" "commit-check"
    "C" "" "commit and-quit" "commit-quit"
    "C" "" "commit confirmed" "commit-conf"
    "C" "" "commit confirmed <1-65535>" "commit-conf"
    "C" "" "commit comment LINE" "commit"
    "C" "" "rollback" "rollback"
    "C" "" "rollback <0-49>" "rollback"
    "C" "" "run LINE" "run"
    "C" "" "load factory-default" "factory"
    "C" "" "load merge terminal" "load"
    "C" "" "load merge terminal relative" "load"
    "C" "" "load override terminal" "load"
    "C" "" "load replace terminal" "load"
    "C" "" "load replace terminal relative" "load"
    "C" "" "load set terminal" "load"
    "C" "" "load set terminal relative" "load"
    "C" "" "load merge WORD" "load-file"
    "C" "" "load override WORD" "load-file"
    "C" "" "load replace WORD" "load-file"
    "C" "" "load set WORD" "load-file"
    "C" "" "load LINE" "later"
    "C" "" "rename LINE" "rename"
    "C" "" "copy LINE" "copy"
    "C" "" "insert LINE" "insert"
    "C" "" "replace pattern WORD with WORD" "replace"
    "C" "" "deactivate LINE" "sleep"
    "C" "" "activate LINE" "wake"
    "C" "" "annotate LINE" "annotate"
};

static SRL_CLI: &[Cmd] = crate::commands! {
    "UC" "" "enter candidate" "conf"
    "UC" "" "enter candidate exclusive" "conf"
    "UC" "" "enter candidate private" "conf"
    "UC" "" "enter running" "end"
    "UC" "" "environment cli-engine type basic" "cli"
    "UC" "" "environment cli-engine type advanced" "cli"
    "UC" "" "quit" "leave"
    "UC" "" "exit" "up"
    "UC" "" "back" "up"
    "UC" "" "exit all" "top"
    "UC" "" "pwc" "pwc"
    "UC" "" "info" "info"
    "UC" "" "info LINE" "info"
    "UC" "" "ping A.B.C.D" "ping"
    "UC" "" "ping A.B.C.D network-instance default" "ping"
    "UC" "" "ping A.B.C.D network-instance default -c <1-1000>" "ping"
    "UC" "" "ping A.B.C.D -c <1-1000>" "ping"
    "UC" "" "traceroute A.B.C.D" "trace"
    "UC" "" "traceroute A.B.C.D network-instance default" "trace"
    "UC" "" "save startup" "save"
    "UC" "" "tools system configuration confirmed-accept" "accept"
    "UC" "" "tools system configuration confirmed-reject" "reject"
    "UC" "" "tools platform chassis reboot" "reboot"
    "UC" "" "history" "sh-hist"
    "UC" "" "show version" "sh-ver"
    "UC" "" "show interface" "sh-int"
    "UC" "" "show interface brief" "sh-brief"
    "UC" "" "show interface IFACE" "sh-int"
    "UC" "" "show arpnd arp-entries" "sh-arp"
    "UC" "" "show system logging buffer messages" "sh-log"
    "UC" "" "show system lldp neighbor" "sh-lldp"
    "UC" "" "show network-instance summary" "sh-ni"
    "UC" "" "show network-instance interfaces" "sh-ni-if"
    "UC" "" "ping6 X:X::X" "s6-ping"
    "UC" "" "ping6 X:X::X -c <1-1000>" "s6-ping"
    "UC" "" "ping6 X:X::X network-instance default" "s6-ping"
    "UC" "" "ping6 X:X::X network-instance default -c <1-1000>" "s6-ping"
    "UC" "" "traceroute6 X:X::X" "s6-trace"
    "UC" "" "traceroute6 X:X::X network-instance default" "s6-trace"
    "UC" "" "show network-instance default route-table ipv6-unicast summary" "s6-route"
    "UC" "" "show arpnd neighbors" "s6-near"
    "UC" "" "show interface all ipv6" "s6-brief"
    "UC" "" "show network-instance default route-table" "sh-route"
    "UC" "" "show network-instance default route-table ipv4-unicast summary" "sh-route"
    "UC" "" "show lag lacp-state" "ld-show"
    "UC" "" "show lag brief" "ld-show"
    "UC" "rl" "show network-instance default protocols bgp neighbor" "pb-sum"
    "UC" "rl" "show network-instance default protocols ospf neighbor" "sh-ospf-nei"
    "UC" "rl" "show network-instance default protocols ospf interface" "sh-ospf-if"
    "UC" "rl" "show network-instance default protocols isis adjacency" "gs-near-isis"
    "UC" "rl" "show network-instance default protocols isis interface" "gs-if-isis"
    "UC" "rl" "show network-instance default protocols isis database" "gs-base-isis"
    "UC" "sl" "show network-instance WORD bridge-table mac-table all" "sh-mac"
    "UC" "" "show system aaa" "later"
    "UC" "" "bash" "later"

    "C" "" "set LINE" "set"
    "C" "" "delete LINE" "delete"
    "C" "" "commit now" "commit-quit"
    "C" "" "commit stay" "commit"
    "C" "" "commit save" "commit-save"
    "C" "" "commit validate" "commit-check"
    "C" "" "commit confirmed" "commit-conf"
    "C" "" "commit confirmed timeout <1-86400>" "commit-conf"
    "C" "" "commit confirmed accept" "accept"
    "C" "" "commit confirmed reject" "reject"
    "C" "" "discard now" "discard-quit"
    "C" "" "discard stay" "discard"
    "C" "" "diff" "diff"
    "C" "" "load factory" "factory"
    "C" "" "load startup" "startup"
};

pub(crate) fn cli(v: Vendor, kind: Kind, mode: char) -> Vec<&'static Cmd> {
    crate::ios::table_of(if v == Vendor::Juniper { JUNOS_CLI } else { SRL_CLI }, &[], &[], "", kind, mode)
}

const NOT_YET: &str = "netzy does not simulate this yet.";

pub(crate) fn prompt(d: &Device, s: &Session) -> String {
    if s.paste.is_some() {
        return String::new();
    }
    let conf = s.at == At::Config;
    if d.vendor == Vendor::Juniper {
        return match conf {
            true => format!("[edit{}{}]\nadmin@{}# ", if s.path.is_empty() { "" } else { " " }, s.path.join(" "), d.hostname),
            false => format!("admin@{}> ", d.hostname),
        };
    }
    let star = if conf && d.draft.as_ref().is_some_and(|x| *x != d.text) { "* " } else { "" };
    format!("--{{ {star}{} }}--[ {} ]--\nA:{}# ", if conf { "candidate shared default" } else { "running" }, s.path.join(" "), d.hostname)
}

/// `| match x`, `| display set`, `| no-more`, `| compare`
fn pipes(line: &str) -> (String, Vec<String>) {
    let mut p = line.split('|').map(|x| x.trim().to_string());
    let first = p.next().unwrap_or_default();
    (if line.contains('"') { line.into() } else { first }, if line.contains('"') { vec![] } else { p.collect() })
}

impl Lab {
    fn tree_find(&self, d: usize, mode: char, line: &str) -> Match {
        let dev = &self.devices[d];
        let iface = |s: &str| port_like(dev.vendor, s);
        Table { cmds: cli(dev.vendor, dev.kind, mode), iface: &iface, types: vec![] }.find(line)
    }

    fn wrong(&self, d: usize, s: &Session, at: usize, what: &str) -> Reply {
        let dev = &self.devices[d];
        if dev.vendor == Vendor::Nokia {
            return err("invalid", format!("Parsing error: Unknown token{}", if what.is_empty() { String::new() } else { format!(" '{what}'") }));
        }
        let pad = " ".repeat(prompt(dev, s).lines().last().unwrap_or("").chars().count() + at);
        err("invalid", format!("{pad}^\n{}", if at == 0 { "unknown command." } else { "syntax error." }))
    }

    /// Junos: what was pasted after `load ... terminal`, into the draft.
    fn take_paste(&mut self, d: usize, s: &Session, how: &str, text: &str) -> Reply {
        let h = head(self.devices[d].vendor);
        let mut list = if how.contains("override") { vec![] } else { self.draft(d) };
        let up = if how.contains("relative") { s.path.join(" ") } else { String::new() };
        if how.contains("replace") {
            // What is marked with "replace:" goes first.
            let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
            let mut path: Vec<String> = vec![up.clone()];
            for l in text.lines().map(str::trim) {
                let bare = l.trim_start_matches("replace:").trim();
                let name = bare.trim_end_matches(['{', ';']).trim();
                if l.starts_with("replace:") {
                    if let Ok(t) = read(v, kind, format!("{} {name}", path.join(" ")).trim()) {
                        drop(v, kind, &mut list, &t.words);
                    }
                }
                if bare.ends_with('{') {
                    path.push(name.into());
                } else if bare == "}" && path.len() > 1 {
                    path.pop();
                }
            }
        }
        let (list, bad, _) = self.taken(d, text, list, &up, how.contains(" set "));
        self.devices[d].draft = Some(list.iter().map(|l| headed(h, l)).collect());
        if bad.is_empty() {
            return ok("load complete");
        }
        let t: Vec<String> = bad.iter().map(|(n, l, _, m)| format!("terminal:{n}: {m}: {l}")).collect();
        err(bad[0].2, format!("{}\nload complete ({} error{})", t.join("\n"), bad.len(), if bad.len() == 1 { "" } else { "s" }))
    }

    pub(crate) fn tree_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        if let Some((how, mut text)) = s.paste.take() {
            if matches!(line.trim(), "\u{4}" | "^D") {
                return self.take_paste(d, s, &how, &text);
            }
            text += line;
            text.push('\n');
            s.paste = Some((how, text));
            return ok("");
        }
        let body = line.trim();
        if body.is_empty() || body.starts_with('#') {
            return ok("");
        }
        if s.history.last().map(String::as_str) != Some(body) {
            s.history.push(body.into());
            if s.history.len() > 200 {
                s.history.remove(0);
            }
        }
        let (v, conf) = (self.devices[d].vendor, s.at == At::Config);
        let (cmd, pipe) = pipes(body);
        // At Nokia the path itself is a command, and "/" starts from the top.
        if v == Vendor::Nokia {
            if cmd == "/" {
                s.path.clear();
                return ok("");
            }
            let first = cmd.trim_start_matches('/').split_whitespace().next().unwrap_or("");
            let known = !matches!(self.tree_find(d, if conf { 'C' } else { 'U' }, &cmd), Match::Invalid(_));
            if !known && (cmd.starts_with('/') || statements(v, self.devices[d].kind).iter().any(|c| c.pat.starts_with(first)) || !s.path.is_empty()) {
                return self.walk(d, s, &cmd);
            }
        }
        match self.tree_find(d, if conf { 'C' } else { 'U' }, &cmd) {
            Match::Ok(id, a) => {
                let mut r = self.tree_run(d, s, id, &a, &pipe);
                for p in &pipe {
                    let (w, x) = p.split_once(' ').unwrap_or((p, ""));
                    let x = x.trim_matches('"');
                    let keep = |yes: bool| r.out.lines().filter(|l| x.split('|').any(|x| l.contains(x)) == yes).collect::<Vec<_>>().join("\n");
                    r.out = match w {
                        "match" | "grep" => keep(true),
                        "except" => keep(false),
                        "count" => format!("Count: {} lines", r.out.lines().count()),
                        "last" => r.out.lines().rev().take(x.parse().unwrap_or(10)).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"),
                        "no-more" | "display" | "compare" | "as" => continue,
                        _ => return self.wrong(d, s, body.find('|').unwrap_or(0) + 2, w),
                    };
                }
                r
            }
            Match::Incomplete => err("incomplete", if v == Vendor::Juniper { "syntax error, expecting <command>." } else { "Parsing error: Incomplete command" }),
            Match::Ambiguous => err("ambiguous", if v == Vendor::Juniper { format!("'{body}' is ambiguous.") } else { format!("Parsing error: Ambiguous token in '{body}'") }),
            Match::Invalid(at) => {
                let first = body.split_whitespace().next().unwrap_or("");
                if v == Vendor::Juniper && ["show", "request", "clear", "monitor", "test", "restart", "file", "start", "op"].contains(&first) && at > 0 {
                    return err("unsupported", NOT_YET);
                }
                let what = body[at.min(body.len())..].split_whitespace().next().unwrap_or("").to_string();
                self.wrong(d, s, at, &what)
            }
        }
    }

    /// Nokia: `interface ethernet-1/1` goes there, `admin-state enable` sets it.
    fn walk(&mut self, d: usize, s: &mut Session, cmd: &str) -> Reply {
        let (top, rest) = match cmd.strip_prefix('/') {
            Some(r) => (true, r.trim()),
            None => (false, cmd),
        };
        let mut full = if top { vec![] } else { s.path.clone() };
        full.push(rest.into());
        let line = full.join(" ");
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        match read(v, kind, &line) {
            Ok(t) => {
                let inner = statements(v, kind).iter().any(|c| c.pat.split(' ').count() > t.words.len()) && t.value == 0;
                if s.at == At::Config && t.full {
                    let mut draft = self.draft(d);
                    put(&mut draft, &t);
                    self.devices[d].draft = Some(draft.into_iter().map(|l| format!("{}{l}", head(v))).collect());
                }
                if s.at == At::Config && !inner && t.full {
                    // One stands where the value belongs, but never higher than before.
                    let mut k = t.words.len() - t.value.max(1);
                    if t.value > 0 {
                        k -= 1;
                    }
                    while k > 0 && read(v, kind, &t.words[..k].join(" ")).is_err() {
                        k -= 1;
                    }
                    if top || k > s.path.len() {
                        s.path = t.words[..k].to_vec();
                    }
                } else if inner {
                    s.path = t.words;
                } else if s.at != At::Config {
                    return err("rejected", "Error: the running configuration cannot be changed here: enter candidate");
                }
                ok("")
            }
            Err(Match::Ambiguous) => err("ambiguous", format!("Parsing error: Ambiguous token in '{cmd}'")),
            Err(_) => self.wrong(d, s, 0, rest.split_whitespace().next().unwrap_or("")),
        }
    }

    /// The draft without the heads of its lines.
    fn draft(&self, d: usize) -> Vec<String> {
        let dev = &self.devices[d];
        let h = head(dev.vendor);
        dev.draft.as_ref().unwrap_or(&dev.text).iter().map(|l| l.strip_prefix(h).unwrap_or(l).to_string()).collect()
    }

    /// Changes the draft: `set` or `delete`, seen from `path`.
    fn change(&mut self, d: usize, s: &Session, delete: bool, rest: &str) -> Reply {
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        let (path, rest) = match rest.strip_prefix('/').filter(|_| v == Vendor::Nokia) {
            Some(r) => (String::new(), r.trim()),
            None => (s.path.join(" "), rest.trim()),
        };
        let mut draft = self.draft(d);
        let mut out = String::new();
        for one in spread(rest) {
            let line = format!("{path} {one}").trim().to_string();
            match read(v, kind, &line) {
                Ok(t) if delete => {
                    if !drop(v, kind, &mut draft, &t.words) {
                        out = if v == Vendor::Juniper { "warning: statement not found".into() } else { format!("Error: Path '/{}' does not exist", t.words.join("/")) };
                    }
                }
                Ok(t) if t.full => put(&mut draft, &t),
                Ok(_) => return err("incomplete", if v == Vendor::Juniper { "syntax error, expecting <statement>." } else { "Parsing error: Missing value" }),
                Err(Match::Ambiguous) => return err("ambiguous", if v == Vendor::Juniper { format!("'{one}' is ambiguous.") } else { "Parsing error: Ambiguous token".into() }),
                Err(Match::Incomplete) => return err("incomplete", if v == Vendor::Juniper { "syntax error, expecting <statement>." } else { "Parsing error: Missing value" }),
                Err(Match::Invalid(at)) => {
                    let first = line.split_whitespace().next().unwrap_or("");
                    let later = if v == Vendor::Juniper { JUNOS_LATER } else { SRL_LATER };
                    let word = line[at.min(line.len())..].split_whitespace().next().unwrap_or("").to_string();
                    // The value is wrong, or it is a part that is not simulated.
                    let value = word.starts_with(|c: char| c.is_ascii_digit());
                    if later.split_whitespace().any(|w| w == first) && at > 0 && !value || later.split_whitespace().any(|w| w == first) && at == 0 {
                        return err("unsupported", format!("{}{NOT_YET}", if v == Vendor::Juniper { "error: " } else { "Error: " }));
                    }
                    return self.wrong(d, s, 4 + at.saturating_sub(path.len()), &word);
                }
                Err(Match::Ok(..)) => {}
            }
        }
        let h = head(v);
        self.devices[d].draft = Some(draft.into_iter().map(|l| headed(h, &l)).collect());
        if out.is_empty() { ok("") } else { err("rejected", out) }
    }

    /// Junos: a remark at a statement of this level. An empty one takes it away.
    fn annotate(&mut self, d: usize, s: &Session, line: &str) -> Reply {
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        let (path, said) = match line.find('"') {
            Some(i) => (line[..i].trim(), unquote(&line[i..])),
            None => match line.rsplit_once(' ') {
                Some((p, w)) => (p.trim(), w.to_string()),
                None => return err("incomplete", "syntax error, expecting <comment>."),
            },
        };
        let Ok(t) = read(v, kind, format!("{} {path}", s.path.join(" ")).trim()) else { return self.wrong(d, s, 9, path) };
        let path = t.words.join(" ");
        let mut list = self.draft(d);
        if !list.iter().any(|l| apart(l).is_none() && under(l, &path)) {
            return err("rejected", "warning: statement not found");
        }
        list.retain(|l| !apart(l).is_some_and(|x| x.0 == REMARK && x.1 == path));
        let said = said.replace(['"', '\n'], " ").trim().trim_start_matches("/*").trim_end_matches("*/").trim().to_string();
        if !said.is_empty() {
            list.push(format!("{REMARK}{path} \"{said}\""));
        }
        let h = head(v);
        self.devices[d].draft = Some(list.iter().map(|l| headed(h, l)).collect());
        ok("")
    }

    /// Junos: another name for a part, a copy of it, another place among its brothers, switched off and on again.
    fn rework(&mut self, d: usize, s: &Session, id: &str, a: &[String]) -> Reply {
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        let h = head(v);
        let stem = s.path.join(" ");
        let mut list = self.draft(d);
        let wrong = || err("incomplete", "syntax error, expecting <statement>.");
        let missing = || err("rejected", "warning: statement not found");
        let full = |x: &str| read(v, kind, format!("{stem} {x}").trim()).map(|t| t.words);
        if id == "replace" {
            let new: Vec<String> = list.iter().map(|l| if under(subject(l), &stem) { l.replace(&a[0], &a[1]) } else { l.clone() }).collect();
            if let Some(l) = new.iter().find(|l| !read(v, kind, subject(l)).is_ok_and(|t| t.full || apart(l).is_some())) {
                return err("rejected", format!("error: '{l}' is not a statement"));
            }
            self.devices[d].draft = Some(new.iter().map(|l| headed(h, l)).collect());
            return ok("");
        }
        let split = |w: &str| a[0].split_once(w).map(|(x, y)| (x.trim().to_string(), y.trim().to_string()));
        let (x, y) = match id {
            "sleep" | "wake" => (a[0].clone(), String::new()),
            "insert" => match split(" before ").or(split(" after ")) {
                Some(p) => p,
                None => return wrong(),
            },
            _ => match split(" to ") {
                Some(p) => p,
                None => return wrong(),
            },
        };
        let Ok(old) = full(&x) else { return self.wrong(d, s, id.len() + 1, &x) };
        let path = old.join(" ");
        if !list.iter().any(|l| under(l, &path)) {
            return missing();
        }
        let asleep = format!("{ASLEEP}{path}");
        match id {
            "sleep" if list.contains(&asleep) => {}
            "sleep" => list.push(asleep),
            "wake" => {
                let n = list.len();
                list.retain(|l| *l != asleep);
                if n == list.len() {
                    return err("rejected", "warning: statement is not inactive");
                }
            }
            _ => {
                let w: Vec<&str> = y.split_whitespace().collect();
                if w.is_empty() || w.len() >= old.len() {
                    return wrong();
                }
                let line = format!("{} {}", old[..old.len() - w.len()].join(" "), w.join(" "));
                let Ok(t) = read(v, kind, &line) else { return self.wrong(d, s, id.len() + x.len() + 5, &y) };
                let to = t.words.join(" ");
                let there = list.iter().any(|l| under(l, &to));
                if id == "insert" {
                    if !there || to == path {
                        return missing();
                    }
                    let (mine, mut rest): (Vec<String>, Vec<String>) = list.into_iter().partition(|l| under(l, &path));
                    let at = if a[0].contains(" before ") { rest.iter().position(|l| under(l, &to)) } else { rest.iter().rposition(|l| under(l, &to)).map(|i| i + 1) };
                    let at = at.unwrap_or(rest.len());
                    rest.splice(at..at, mine);
                    list = rest;
                } else {
                    if there {
                        return err("rejected", format!("error: target '{}' already exists", w.last().unwrap()));
                    }
                    let new = |l: &String| {
                        let (pre, x, post) = apart(l).unwrap_or(("", l.as_str(), ""));
                        under(x, &path).then(|| format!("{pre}{to}{}{post}", &x[path.len()..]))
                    };
                    if id == "rename" {
                        list = list.iter().map(|l| new(l).unwrap_or(l.clone())).collect();
                    } else {
                        let more: Vec<String> = list.iter().filter_map(new).collect();
                        let at = list.iter().rposition(|l| under(l, &path)).map_or(list.len(), |i| i + 1);
                        list.splice(at..at, more);
                    }
                }
            }
        }
        self.devices[d].draft = Some(list.iter().map(|l| headed(h, l)).collect());
        ok("")
    }

    /// Problems of the draft in the words of the vendor.
    fn check(&self, d: usize) -> Option<String> {
        let dev = &self.devices[d];
        let draft = dev.draft.as_ref()?;
        let (_, bad) = settle(dev, draft);
        let h = head(dev.vendor);
        let t: Vec<String> = bad
            .iter()
            .map(|(k, m)| {
                let l = draft.get(*k).map(|l| l.strip_prefix(h).unwrap_or(l)).unwrap_or("");
                if dev.vendor == Vendor::Juniper { format!("[edit]\n  '{l}'\n    {m}") } else { format!("Error: /{}: {m}", l.replace(' ', "/")) }
            })
            .collect();
        (!t.is_empty()).then(|| t.join("\n") + if dev.vendor == Vendor::Juniper { "\nerror: commit failed: (statements constraint check failed)" } else { "\nError: validation failed" })
    }

    /// Makes the draft the configuration. `keep`: also after a restart.
    pub(crate) fn commit(&mut self, d: usize, keep: bool) {
        let dev = &mut self.devices[d];
        if let Some(t) = dev.draft.take() {
            if t != dev.text {
                let old = std::mem::take(&mut dev.text);
                dev.past.insert(0, old);
                dev.past.truncate(50);
                crate::dialect::settle(dev, t);
            }
        }
        if keep {
            dev.startup = Some(dev.text.clone());
        }
    }

    fn told(&self, d: usize, lines: &[String], path: &[String], how: &str) -> String {
        let dev = &self.devices[d];
        let (h, v) = (head(dev.vendor), dev.vendor);
        let stem = path.join(" ");
        let list: Vec<&str> = lines.iter().map(|l| l.strip_prefix(h).unwrap_or(l)).filter(|l| under(subject(l), &stem) && match apart(l) { None => true, Some(x) => how == "set" && x.0 == ASLEEP }).collect();
        if how == "set" {
            return list.iter().map(|l| headed(h, l)).collect::<Vec<_>>().join("\n");
        }
        let asleep: Vec<&str> = lines.iter().filter_map(|l| l.strip_prefix(ASLEEP)).collect();
        let list: Vec<String> = list.iter().map(|l| asleep.iter().filter(|p| under(l, p)).fold(l.to_string(), |l, p| marked(&l, p, stem.split_whitespace().count(), DROWSY))).collect();
        let remarks: Vec<(&str, String)> = lines.iter().filter_map(|l| apart(l)).filter(|x| x.0 == REMARK).map(|x| (x.1, format!("{SAID}{}{SAID}", unquote(x.2).replace(' ', &GAP.to_string())))).collect();
        let list: Vec<String> = list.iter().map(|l| {
            let plain = l.replace(DROWSY, "");
            remarks.iter().filter(|(p, _)| under(&plain, p)).fold(l.clone(), |l, (p, m)| marked(&l, p, stem.split_whitespace().count(), m))
        }).collect();
        let cut: Vec<&str> = list.iter().map(|l| l[stem.len().min(l.len())..].trim_start()).filter(|l| !l.is_empty()).collect();
        let mut out = vec![];
        // In the order the first words come in the text.
        blocks(&cut, if v == Vendor::Nokia { 4 } else { 0 }, if v == Vendor::Juniper { ";" } else { "" }, &mut out);
        out.iter()
            .flat_map(|l| match l.split_once(SAID).and_then(|(pad, r)| r.split_once(SAID).map(|(m, r)| (pad, m, r))) {
                Some((pad, m, r)) => vec![format!("{pad}/* {} */", m.replace(GAP, " ")), format!("{pad}{r}")],
                None => vec![l.clone()],
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace(DROWSY, "inactive: ")
    }

    fn versus(&self, d: usize, old: &[String]) -> String {
        let dev = &self.devices[d];
        let new = dev.draft.as_ref().unwrap_or(&dev.text);
        let h = head(dev.vendor);
        let mut rows: Vec<(char, &str)> = old.iter().filter(|l| !new.contains(l)).map(|l| ('-', l.strip_prefix(h).unwrap_or(l))).collect();
        rows.extend(new.iter().filter(|l| !old.contains(l)).map(|l| ('+', l.strip_prefix(h).unwrap_or(l))));
        if dev.vendor == Vendor::Nokia {
            return rows.iter().map(|(s, l)| format!("{s}   {l}")).collect::<Vec<_>>().join("\n");
        }
        let mut out: Vec<String> = vec![];
        let mut last = String::new();
        rows.sort_by_key(|r| r.1.split(' ').take(2).collect::<Vec<_>>().join(" "));
        for (s, l) in rows {
            let w: Vec<&str> = l.splitn(3, ' ').collect();
            let (up, rest) = if w.len() == 3 { (w[..2].join(" "), w[2]) } else { (w[0].to_string(), *w.get(1).unwrap_or(&"")) };
            if up != last {
                out.push(format!("[edit {up}]"));
                last = up;
            }
            out.push(format!("{s}  {rest};"));
        }
        out.join("\n")
    }

    fn tree_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String], pipe: &[String]) -> Reply {
        let junos = self.devices[d].vendor == Vendor::Juniper;
        let has = |w: &str| pipe.iter().any(|p| p.starts_with(w));
        match id {
            "s6-ping" => return self.ping_six(d, a[0].parse().unwrap(), a.get(1).and_then(|n| n.parse().ok()).unwrap_or(5), 104),
            "s6-trace" => return self.trace_six(d, a[0].parse().unwrap()),
            _ if id.starts_with("pb-") || id.starts_with("pv-") => return self.peers_show(d, id),
            _ if id.starts_with("s6-") => return self.six_show(d, id, a),
            "ld-show" => return self.lag_show(d, id),
            "vs-ike" | "vs-esp" => return self.vpn_show(d, id),
            "nothing" => {}
            "sh-log" => return ok(self.devices[d].journal.join("\n")),
            "cli" => return ok(if junos { format!("Screen length or width set to {}", a[0]) } else { String::new() }),
            "later" => return err("unsupported", NOT_YET),
            "leave" => {
                *s = Session { history: std::mem::take(&mut s.history), ..Default::default() };
                return Reply { closed: true, ..Default::default() };
            }
            "conf" => {
                s.at = At::Config;
                let changed = self.devices[d].draft.as_ref().is_some_and(|x| *x != self.devices[d].text);
                return ok(match (junos, changed) {
                    (true, true) => "Entering configuration mode\nThe configuration has been changed but not committed",
                    (true, false) => "Entering configuration mode",
                    _ => "",
                });
            }
            "end" | "exit" | "up" | "top" => {
                if id == "top" || !s.path.is_empty() && id != "end" {
                    if id == "top" || id == "exit" {
                        s.path.clear();
                    } else {
                        self.step_up(d, s);
                    }
                    return ok("");
                }
                if id == "up" {
                    return ok("");
                }
                s.at = At::User;
                s.path.clear();
                let left = self.devices[d].draft.as_ref().is_some_and(|x| *x != self.devices[d].text);
                return ok(if junos { format!("{}Exiting configuration mode", if left { "The configuration has been changed but not committed\n" } else { "" }) } else { String::new() });
            }
            "edit" => {
                let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
                let line = format!("{} {}", s.path.join(" "), a[0]);
                return match read(v, kind, line.trim()) {
                    Ok(t) => {
                        s.path = t.words;
                        ok("")
                    }
                    Err(Match::Invalid(at)) => self.wrong(d, s, 5 + at.saturating_sub(s.path.join(" ").len()), ""),
                    Err(_) => err("incomplete", "syntax error, expecting <statement>."),
                };
            }
            "pwc" => return ok(format!("Present Working Context:\n    /{}", s.path.join(" "))),
            "set" | "delete" => {
                if a.is_empty() && s.path.is_empty() {
                    self.devices[d].draft = Some(vec![]);
                    return ok("");
                }
                return self.change(d, s, id == "delete", a.first().map(String::as_str).unwrap_or(""));
            }
            "load" => {
                s.paste = Some((s.history.last().map(|l| l.split('|').next().unwrap_or("").trim().to_string()).unwrap_or_default(), String::new()));
                return ok("[Type ^D at a new line to end input]");
            }
            "load-file" => return err("rejected", format!("error: cannot open '{}': No such file or directory\n# netzy: there are no files on the device; load merge terminal takes what you paste", a[0])),
            "annotate" => return self.annotate(d, s, &a[0]),
            "rename" | "copy" | "insert" | "replace" | "sleep" | "wake" => return self.rework(d, s, id, a),
            "commit" | "commit-quit" | "commit-check" | "commit-conf" | "commit-save" => {
                if let Some(t) = self.check(d) {
                    return err("rejected", t);
                }
                if id == "commit-check" {
                    return ok(if junos { "configuration check succeeds" } else { "All changes are valid" });
                }
                let waits = id == "commit-conf";
                // At Junos a commit is there after a restart too; SR Linux wants "save startup".
                self.commit(d, junos && !waits || id == "commit-save");
                if matches!(id, "commit-quit") || !junos && id != "commit" {
                    s.at = At::User;
                    s.path.clear();
                }
                let n = a.first().cloned().unwrap_or("10".into());
                return ok(match (junos, waits) {
                    (true, true) => format!("commit confirmed will be automatically rolled back in {n} minutes unless confirmed\ncommit complete\n\n# netzy: here it is taken back by a restart unless you commit again"),
                    (true, false) => format!("commit complete{}", if id == "commit-quit" { "\nExiting configuration mode" } else { "" }),
                    (_, true) => "Commit confirmed (automatic rollback unless confirmed)\nnetzy: here it is taken back by a restart, or by tools system configuration confirmed-reject".into(),
                    _ => "All changes have been committed. Leaving candidate mode.".into(),
                });
            }
            "accept" => {
                self.devices[d].startup = Some(self.devices[d].text.clone());
                return ok("");
            }
            "reject" => {
                if let Some(t) = self.devices[d].past.first().cloned() {
                    self.devices[d].draft = Some(t);
                    self.commit(d, false);
                }
                return ok("");
            }
            "save" => {
                self.devices[d].startup = Some(self.devices[d].text.clone());
                return ok("/system:\n    Saved current running configuration as initial (startup) configuration '/etc/opt/srlinux/config.json'");
            }
            "factory" | "startup" => {
                let mut x = self.devices[d].clone();
                x.hostname = x.name.clone();
                x.factory();
                let t = if id == "factory" { Some(x.text) } else { self.devices[d].startup.clone() };
                self.devices[d].draft = t.or(self.devices[d].draft.take());
                return ok(if junos { "warning: activating factory configuration" } else { "" });
            }
            "discard" | "discard-quit" => {
                self.devices[d].draft = None;
                if id == "discard-quit" {
                    s.at = At::User;
                    s.path.clear();
                }
                return ok("All changes have been discarded.");
            }
            "rollback" => {
                let n: usize = a.first().and_then(|x| x.parse().ok()).unwrap_or(0);
                let dev = &mut self.devices[d];
                let t = if n == 0 { Some(dev.text.clone()) } else { dev.past.get(n - 1).cloned() };
                return match t {
                    Some(t) => {
                        dev.draft = Some(t);
                        ok("load complete")
                    }
                    None => err("rejected", format!("error: rollback {n}: there is no such configuration")),
                };
            }
            "run" => {
                let mut x = Session { history: s.history.clone(), ..Default::default() };
                let line = std::iter::once(a[0].clone()).chain(pipe.iter().cloned()).collect::<Vec<_>>().join(" | ");
                let mut r = self.tree_exec(d, &mut x, &line);
                r.closed = false;
                return r;
            }
            "diff" => return ok(self.versus(d, &self.devices[d].text.clone())),
            "show" if has("compare") => {
                let n: usize = pipe.iter().find_map(|p| p.strip_prefix("compare rollback ")?.parse().ok()).unwrap_or(0);
                let old = if n == 0 { self.devices[d].text.clone() } else { self.devices[d].past.get(n - 1).cloned().unwrap_or_default() };
                return ok(self.versus(d, &old));
            }
            "show" | "sh-conf" => {
                let dev = &self.devices[d];
                let lines = if id == "show" { dev.draft.as_ref().unwrap_or(&dev.text) } else { &dev.text };
                let rest = a.first().map(String::as_str).unwrap_or("");
                let line = if id == "show" { format!("{} {rest}", s.path.join(" ")) } else { rest.into() };
                let path = match line.trim() {
                    "" => vec![],
                    l => match read(dev.vendor, dev.kind, l) {
                        Ok(t) => t.words,
                        Err(_) => return self.wrong(d, s, 5, ""),
                    },
                };
                return ok(self.told(d, lines, &path, if has("display set") { "set" } else { "" }));
            }
            "info" => {
                let dev = &self.devices[d];
                let mut words: Vec<&str> = a.first().map(|x| x.split_whitespace().collect()).unwrap_or_default();
                let mut from = if s.at == At::Config { "candidate" } else { "running" };
                let mut flat = false;
                if let Some(i) = words.iter().position(|w| *w == "flat") {
                    words.remove(i);
                    flat = true;
                }
                if let Some(i) = words.iter().position(|w| *w == "from") {
                    match words.get(i + 1).copied() {
                        Some("running" | "startup" | "candidate" | "state") => {
                            from = words[i + 1];
                            words.drain(i..i + 2);
                        }
                        _ => return self.wrong(d, s, 0, "from"),
                    }
                }
                let empty = vec![];
                let lines = match from {
                    "candidate" => dev.draft.as_ref().unwrap_or(&dev.text),
                    "startup" => dev.startup.as_ref().unwrap_or(&empty),
                    "state" => return err("unsupported", NOT_YET),
                    _ => &dev.text,
                };
                let rest = words.join(" ");
                let line = match rest.strip_prefix('/') {
                    Some(r) => r.trim().to_string(),
                    None => format!("{} {rest}", s.path.join(" ")).trim().to_string(),
                };
                let path = match line.as_str() {
                    "" => vec![],
                    l => match read(dev.vendor, dev.kind, l) {
                        Ok(t) => t.words,
                        Err(_) => return self.wrong(d, s, 0, &rest),
                    },
                };
                return ok(self.told(d, lines, &path, if flat { "set" } else { "" }));
            }
            "reboot" => {
                self.reload(d);
                *s = Session::default();
                return ok(if junos { "Reboot the system ? [yes,no] (no) yes\n\n*** FINAL System shutdown message ***" } else { "Rebooting" });
            }
            "zeroize" => {
                self.devices[d].startup = None;
                self.reload(d);
                *s = Session::default();
                return ok("warning: System will be rebooted and may not boot without configuration");
            }
            "clear-arp" => self.devices[d].arp.clear(),
            "clear-mac" => self.devices[d].macs.clear(),
            "clear-count" => self.devices[d].ifaces.iter_mut().for_each(|f| f.count = Counters::default()),
            "sh-hist" => return ok(s.history.iter().map(|h| format!("  {h}")).collect::<Vec<_>>().join("\n")),
            "ping" | "trace" => return self.unix_probe(d, id, a),
            "sv-clear-lease" => self.devices[d].leases.clear(),
            "sv-clear-nat" => self.devices[d].nat_table.clear(),
            _ if id.starts_with("sv-") => return self.service_show(d, id),
            _ => return self.tree_show(d, id, a),
        }
        ok("")
    }

    /// One level up: over the name of a list as well.
    fn step_up(&self, d: usize, s: &mut Session) {
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        let table = statements(v, kind);
        loop {
            s.path.pop();
            let n = s.path.len();
            // A place where one could stop: no pattern expects a parameter next that names what we left.
            let open = n > 0 && {
                let line = s.path.join(" ");
                let iface = |x: &str| port_like(v, x);
                let next = Table { cmds: table.clone(), iface: &iface, types: vec![] }.next(&format!("{line} ")).unwrap_or_default();
                next.iter().all(|w| w.starts_with(|c: char| c.is_ascii_uppercase() || c == '<')) && !next.is_empty()
            };
            if n == 0 || !open {
                return;
            }
        }
    }

    pub(crate) fn tree_help(&self, d: usize, s: &Session, line: &str) -> String {
        let words = self.tree_next(d, s, line);
        if words.is_empty() {
            return "No valid completions".into();
        }
        let wide = words.iter().map(|x| x.len()).max().unwrap_or(0).max(12);
        format!("Possible completions:\n{}", words.iter().map(|w| format!("  {w:wide$}  {}", if w == "<cr>" { "Execute this command" } else { crate::show::help_text(line, w) }).trim_end().to_string()).collect::<Vec<_>>().join("\n"))
    }

    /// What can come next, commands and statements alike.
    fn tree_next(&self, d: usize, s: &Session, line: &str) -> Vec<String> {
        let dev = &self.devices[d];
        let iface = |x: &str| port_like(dev.vendor, x);
        let conf = s.at == At::Config;
        let inside = |rest: &str| -> Vec<String> {
            let (path, rest) = match rest.strip_prefix('/') {
                Some(r) => (String::new(), r.trim_start()),
                None => (s.path.join(" "), rest),
            };
            let full = if path.is_empty() { rest.to_string() } else { format!("{path} {rest}") };
            grammar(dev.vendor, dev.kind, &iface, Some(dev)).next(&spell(dev.vendor, &full).unwrap_or(full)).unwrap_or_default()
        };
        let word = line.split_whitespace().next().unwrap_or("");
        let typed = line.contains(' ');
        if typed && (conf && (matches!(word, "set" | "delete") || dev.vendor == Vendor::Juniper && matches!(word, "edit" | "show" | "rename" | "copy" | "insert" | "deactivate" | "activate")) || word == "info") {
            return inside(line.split_once(' ').map(|x| x.1.trim_start()).unwrap_or(""));
        }
        if typed && line.starts_with("show configuration ") {
            return inside(line.trim_start_matches("show configuration "));
        }
        if let Some(rest) = line.strip_prefix("run ").filter(|_| conf) {
            return self.tree_next(d, &Session::default(), rest);
        }
        let types = dev.ifaces.iter().filter(|f| f.kind == PortKind::Physical).map(|f| f.name.clone()).collect();
        let mut w = Table { cmds: cli(dev.vendor, dev.kind, if conf { 'C' } else { 'U' }), iface: &iface, types }.next(line).unwrap_or_default();
        if dev.vendor == Vendor::Nokia && (w.is_empty() || !typed) {
            w.extend(inside(line));
            w.sort();
            w.dedup();
        }
        w
    }

    pub(crate) fn tree_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        if line.is_empty() || line.ends_with(' ') {
            return None;
        }
        let words = self.tree_next(d, s, line);
        let last = line.rsplit(' ').next()?;
        let [one] = words.as_slice() else { return None };
        one.to_lowercase().starts_with(&last.to_lowercase()).then(|| format!("{}{one} ", &line[..line.len() - last.len()]))
    }

    /// Whole configurations: `set` lines or blocks. Everything that can be read is taken.
    pub(crate) fn tree_load(&mut self, d: usize, text: &str, boot: bool) -> Vec<(usize, String, &'static str, String)> {
        let h = head(self.devices[d].vendor);
        let list: Vec<String> = if boot { vec![] } else { self.devices[d].text.iter().map(|l| l.strip_prefix(h).unwrap_or(l).to_string()).collect() };
        let (list, mut bad, from) = self.taken(d, text, list, "", false);
        let text: Vec<String> = list.iter().map(|l| headed(h, l)).collect();
        for (k, m) in settle(&self.devices[d], &text).1 {
            let n = from.get(&list[k]).copied();
            bad.push((n.unwrap_or(0), list[k].clone(), "rejected", m));
        }
        self.devices[d].draft = Some(text);
        self.commit(d, false);
        bad
    }

    /// Puts a text into a list of statements: what comes out, what did not fit, and the line each one came from. `up`: where it belongs.
    fn taken(&self, d: usize, text: &str, mut list: Vec<String>, up: &str, flat: bool) -> Taken {
        let (v, kind) = (self.devices[d].vendor, self.devices[d].kind);
        let nested = !flat && text.lines().any(|l| l.trim_end().ends_with('{') || l.trim_end().ends_with(';') && v == Vendor::Juniper);
        let rows: Vec<(usize, String)> = if nested { flatten(v, text) } else { text.lines().enumerate().map(|(n, l)| (n + 1, l.trim().to_string())).collect() };
        let mut bad = vec![];
        let mut from: BTreeMap<String, usize> = BTreeMap::new();
        for (n, l) in rows {
            let first = l.split_whitespace().next().unwrap_or("");
            if let Some((what, Ok(t), rest)) = apart(&l).filter(|_| v == Vendor::Juniper).map(|(w, p, r)| (w, read(v, kind, format!("{up} {p}").trim()), r)) {
                let l = format!("{what}{}{rest}", t.words.join(" "));
                from.insert(l.clone(), n);
                if !list.contains(&l) {
                    list.push(l);
                }
                continue;
            }
            if l.is_empty() || l.starts_with(['#', '!', '[']) || matches!(l.as_str(), "configure" | "exit" | "enter candidate" | "commit" | "commit now" | "commit stay" | "exit configuration-mode") || first == "version" || l.starts_with("set version ") {
                continue;
            }
            let delete = !nested && first == "delete";
            let rest = if nested { l.as_str() } else { l.strip_prefix(first).unwrap_or("").trim().trim_start_matches('/').trim() };
            if !nested && !delete && first != "set" {
                bad.push((n, l.clone(), "invalid", "unknown command.".into()));
                continue;
            }
            for one in spread(rest) {
                match read(v, kind, format!("{up} {one}").trim()) {
                    Ok(t) if delete => {
                        if !drop(v, kind, &mut list, &t.words) {
                            bad.push((n, l.clone(), "rejected", "statement not found".into()));
                        }
                    }
                    Ok(t) if t.full => {
                        from.insert(t.words.join(" "), n);
                        put(&mut list, &t);
                    }
                    Ok(_) | Err(Match::Incomplete) => bad.push((n, l.clone(), "incomplete", "a value is missing".into())),
                    Err(Match::Ambiguous) => bad.push((n, l.clone(), "ambiguous", "ambiguous".into())),
                    Err(_) => {
                        let later = if v == Vendor::Juniper { JUNOS_LATER } else { SRL_LATER };
                        let known = later.split_whitespace().any(|w| one.starts_with(w));
                        bad.push((n, l.clone(), if known { "unsupported" } else { "invalid" }, if known { NOT_YET.into() } else { "syntax error".into() }));
                    }
                }
            }
        }
        (list, bad, from)
    }
}

/// What one types to get from one text to another.
pub(crate) fn between(v: Vendor, kind: Kind, old: &[String], goal: &[String], gone: &[String]) -> Vec<String> {
    let h = head(v);
    let bare = |t: &[String]| -> Vec<String> { t.iter().map(|l| l.strip_prefix(h).unwrap_or(l).to_string()).collect() };
    let (mut now, goal, gone) = (bare(old), bare(goal), bare(gone));
    let mut out = vec![];
    let stem = |l: &str| read(v, kind, l).ok().filter(|t| t.value > 0).map(|t| t.words[..t.words.len() - t.value].join(" "));
    for l in gone.iter().filter(|l| !goal.contains(l)) {
        // A new value takes the place of the old one by itself, and an empty head goes with what fills it.
        let replaced = stem(l).is_some_and(|s| goal.iter().any(|g| stem(g).as_deref() == Some(&s))) || goal.iter().any(|g| under(g, l));
        if replaced || !now.iter().any(|x| under(x, l)) {
            continue;
        }
        let words: Vec<String> = match read(v, kind, l) {
            Ok(t) => t.words[..t.words.len() - if t.value > 0 { t.value } else { 0 }].to_vec(),
            Err(_) => continue,
        };
        // As far up as nothing else is left there.
        let mut cut = words.len();
        while cut > 2 {
            let up = words[..cut - 1].join(" ");
            let whole = read(v, kind, &up).is_ok();
            if goal.iter().any(|g| under(g, &up)) || !whole && cut < words.len() {
                break;
            }
            if whole {
                cut -= 1;
            } else {
                break;
            }
        }
        let words = &words[..cut];
        if drop(v, kind, &mut now, words) {
            out.push(format!("delete {}{}", if v == Vendor::Nokia { "/ " } else { "" }, words.join(" ")));
        }
    }
    for l in &goal {
        if now.contains(l) || now.iter().any(|x| under(x, l)) {
            continue;
        }
        if let Ok(t) = read(v, kind, l) {
            put(&mut now, &t);
            out.push(format!("{h}{l}"));
        }
    }
    // Terms are asked in the order of the text, and new ones always come last: then the filter is written anew.
    for kind in ["firewall family inet filter", "firewall family inet6 filter"] {
        let terms = |t: &[String], name: &str| -> Vec<String> { t.iter().filter(|l| under(l, &format!("{kind} {name}"))).cloned().collect() };
        let mut names: Vec<String> = goal.iter().filter_map(|l| l.strip_prefix(&format!("{kind} "))?.split(' ').next().map(String::from)).collect();
        names.dedup();
        for name in names.iter().filter(|n| terms(&now, n) != terms(&goal, n)) {
            out.retain(|l| !l.contains(&format!("{kind} {name} ")));
            out.push(format!("delete {kind} {name}"));
            out.extend(terms(&goal, name).iter().map(|l| format!("{h}{l}")));
        }
    }
    // The same goes for the policies of routes, and for the order in which a neighbour asks them.
    let mut heads: Vec<(String, bool)> = vec![];
    for l in &goal {
        let w: Vec<&str> = l.split(' ').collect();
        let h = match w[..] {
            ["policy-options", "policy-statement", _, "term", ..] => (w[..3].join(" "), true),
            ["routing-policy", "policy", _, "statement", ..] => (w[..3].join(" "), true),
            [.., "export" | "import" | "export-policy" | "import-policy", _] => (w[..w.len() - 1].join(" "), false),
            _ => continue,
        };
        if !heads.contains(&h) {
            heads.push(h);
        }
    }
    for (head, terms) in heads {
        let of = |t: &[String]| -> Vec<String> { t.iter().filter(|l| under(l, &head)).cloned().collect() };
        let names = |t: &[String]| -> Vec<String> {
            let mut x: Vec<String> = of(t).iter().filter_map(|l| { let r = l[head.len()..].trim(); if terms { r.strip_prefix("term ").or(r.strip_prefix("statement "))?.split(' ').next().map(String::from) } else { Some(r.into()) } }).collect();
            x.dedup();
            x
        };
        if names(&now) != names(&goal) {
            let own = format!("{h}{head} ");
            out.retain(|l| !l.starts_with(&own) && !l.starts_with(&format!("delete {}{head} ", if v == Vendor::Nokia { "/ " } else { "" })));
            out.push(format!("delete {}{head}", if v == Vendor::Nokia { "/ " } else { "" }));
            out.extend(of(&goal).iter().map(|l| format!("{h}{l}")));
        }
    }
    if out.is_empty() {
        return out;
    }
    let (a, z) = if v == Vendor::Juniper { ("configure", "commit and-quit") } else { ("enter candidate", "commit now") };
    out.insert(0, a.into());
    out.push(z.into());
    out
}

/// Commands this version knows, for a list: mode and pattern.
pub(crate) fn commands(v: Vendor, kind: Kind) -> Vec<(&'static str, String)> {
    let mut t: Vec<(&'static str, String)> = vec![];
    for (m, name) in [('U', if v == Vendor::Juniper { "operational" } else { "running" }), ('C', if v == Vendor::Juniper { "configuration" } else { "candidate" })] {
        for c in cli(v, kind, m) {
            if !matches!(c.pat, "set LINE" | "delete LINE") && !t.iter().any(|x| x.1 == c.pat) {
                t.push((name, c.pat.into()));
            }
        }
    }
    let head = if v == Vendor::Juniper { "set " } else { "set / " };
    t.extend(statements(v, kind).iter().map(|c| ("statement", format!("{head}{}", c.pat))));
    t
}
