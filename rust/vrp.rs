//! The Huawei VRP dialect: views, commands, messages and configuration text.
use crate::grammar::*;
use crate::ios::{filter, split_pipe, starts, At, Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::sim::*;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}
fn rejected(out: &str) -> Reply {
    err("rejected", format!("Error: {out}"))
}

pub const NOT_YET: &str = "Error: netzy does not simulate this command yet.";

// Views: U user, S system, I interface, V vlan, R OSPF, A OSPF area.
// Devices: r router, s layer 2 switch, l layer 3 switch.
pub static CMDS: &[Cmd] = crate::commands! {
    "U" "" "system-view" "system"
    "USIVRALDBXKTYZWM689" "" "quit" "quit"
    "SIVRALDBXKTYZW68" "" "return" "return"
    "U" "" "save" "save"
    "U" "" "reset saved-configuration" "erase"
    "U" "" "reboot" "reboot"
    "U" "" "reboot fast" "reboot"
    "U" "" "reset arp all" "reset-arp"
    "U" "" "reset arp dynamic" "reset-arp"
    "U" "" "reset counters interface" "reset-count"
    "U" "" "terminal monitor" "nothing"
    "U" "" "undo terminal monitor" "nothing"
    "U" "" "screen-length <0-512> temporary" "nothing"
    "USIVRALDBXKTYZWM689" "" "ping LINE" "ping"
    "USIVRALDBXKTYZWM689" "" "tracert A.B.C.D" "tracert"
    "USIVRALDBXKTYZWM689" "" "display version" "d-ver"
    "USIVRALDBXKTYZWM689" "" "display clock" "d-clock"
    "USIVRALDBXKTYZWM689" "" "display logbuffer" "d-log"
    "USIVRALDBXKTYZWM689" "" "display history-command" "d-hist"
    "USIVRALDBXKTYZWM689" "" "display current-configuration" "d-cur"
    "USIVRALDBXKTYZWM689" "" "display current-configuration interface IFACE" "d-cur-if"
    "USIVRALDBXKTYZWM689" "" "display saved-configuration" "d-saved"
    "SIVRALDBXKTYZW68" "" "display this" "d-this"
    "USIVRALDBXKTYZWM689" "" "display interface" "d-int"
    "USIVRALDBXKTYZWM689" "" "display interface IFACE" "d-int"
    "USIVRALDBXKTYZWM689" "" "display interface brief" "d-int-brief"
    "USIVRALDBXKTYZWM689" "" "display interface description" "d-int-desc"
    "USIVRALDBXKTYZWM689" "" "display ip interface brief" "d-ip-brief"
    "USIVRALDBXKTYZWM689" "" "display ip routing-table" "d-route"
    "USIVRALDBXKTYZWM689" "" "display ip routing-table A.B.C.D" "d-route-to"
    "USIVRALDBXKTYZWM689" "" "display ip routing-table protocol static" "d-route-s"
    "USIVRALDBXKTYZWM689" "" "display ip routing-table protocol direct" "d-route-d"
    "USIVRALDBXKTYZWM689" "rl" "display ip routing-table protocol ospf" "d-route-o"
    "USIVRALDBXKTYZWM689" "rl" "display ospf peer" "d-ospf-peer"
    "USIVRALDBXKTYZWM689" "rl" "display ospf peer brief" "d-ospf-brief"
    "USIVRALDBXKTYZWM689" "rl" "display ospf interface" "d-ospf-if"
    "USIVRALDBXKTYZWM689" "rl" "display ospf routing" "d-ospf-route"
    "USIVRALDBXKTYZWM689" "sl" "display stp" "d-stp"
    "USIVRALDBXKTYZWM689" "sl" "display stp brief" "d-stp-brief"
    "USIVRALDBXKTYZWM689" "" "display arp" "d-arp"
    "USIVRALDBXKTYZWM689" "" "display arp all" "d-arp"
    "USIVRALDBXKTYZWM689" "sl" "display vlan" "d-vlan"
    "USIVRALDBXKTYZWM689" "sl" "display vlan <1-4094>" "d-vlan"
    "USIVRALDBXKTYZWM689" "sl" "display port vlan" "d-port"
    "USIVRALDBXKTYZWM689" "sl" "display port vlan IFACE" "d-port"
    "USIVRALDBXKTYZWM689" "sl" "display mac-address" "d-mac"
    "USIVRALDBXKTYZWM689" "sl" "display mac-address dynamic" "d-mac"
    "USIVRALDBXKTYZWM689" "sl" "display mac-address vlan <1-4094>" "d-mac-vlan"
    "USIVRALDBXKTYZWM689" "sl" "display mac-address IFACE" "d-mac-if"
    "U" "sl" "reset mac-address" "reset-mac"
    "SIVRALDBXKTYZW68" "sl" "undo mac-address dynamic" "reset-mac"

    "S" "" "sysname WORD" "name"
    "S" "" "undo sysname" "no-name"
    "S" "" "header shell information LINE" "header"
    "S" "" "undo header shell" "no-header"
    "S" "" "info-center enable" "nothing"
    "S" "" "undo info-center enable" "nothing"
    "SIVRALDBXKTYZW68" "" "interface IFACE" "int"
    "S" "" "undo interface IFACE" "no-int"
    "S" "sl" "port-group group-member LINE" "group"
    "SV" "sl" "vlan <1-4094>" "vlan"
    "S" "sl" "undo vlan <1-4094>" "no-vlan"
    "S" "sl" "vlan batch LINE" "batch"
    "S" "sl" "undo vlan batch LINE" "no-batch"
    "S" "" "ip route-static A.B.C.D MASK A.B.C.D" "route-via"
    "S" "" "ip route-static A.B.C.D MASK A.B.C.D preference <1-255>" "route-via-pref"
    "S" "" "ip route-static A.B.C.D MASK A.B.C.D description LINE" "route-via-desc"
    "S" "" "ip route-static A.B.C.D MASK A.B.C.D preference <1-255> description LINE" "route-via-both"
    "S" "" "ip route-static A.B.C.D MASK IFACE" "route-out"
    "S" "" "ip route-static A.B.C.D MASK IFACE preference <1-255>" "route-out-pref"
    "S" "" "ip route-static A.B.C.D MASK IFACE A.B.C.D" "route-full"
    "S" "" "ip route-static A.B.C.D MASK IFACE A.B.C.D preference <1-255>" "route-full-pref"
    "S" "" "undo ip route-static A.B.C.D MASK" "no-route"
    "S" "" "undo ip route-static A.B.C.D MASK A.B.C.D" "no-route-via"
    "S" "" "undo ip route-static A.B.C.D MASK IFACE" "no-route-out"
    "S" "" "undo ip route-static A.B.C.D MASK IFACE A.B.C.D" "no-route-out"

    "S" "sl" "stp enable" "p-stp-on"
    "S" "sl" "undo stp enable" "p-stp-off"
    "S" "sl" "stp disable" "p-stp-off"
    "S" "sl" "stp mode stp" "p-stp-mode-stp"
    "S" "sl" "stp mode rstp" "p-stp-mode-rstp"
    "S" "sl" "stp mode mstp" "p-stp-mode-mstp"
    "S" "sl" "undo stp mode" "p-stp-mode-mstp"
    "S" "sl" "stp priority <0-61440>" "p-stp-prio"
    "S" "sl" "undo stp priority" "p-stp-no-prio"
    "S" "sl" "stp root primary" "p-stp-root1"
    "S" "sl" "stp root secondary" "p-stp-root2"
    "S" "sl" "undo stp root" "p-stp-no-prio"
    "S" "sl" "stp instance <0-0> priority <0-61440>" "p-stp-prio"
    "S" "sl" "undo stp instance <0-0> priority" "p-stp-no-prio"
    "S" "sl" "stp instance <0-0> root primary" "p-stp-root1"
    "S" "sl" "stp instance <0-0> root secondary" "p-stp-root2"
    "S" "sl" "undo stp instance <0-0> root" "p-stp-no-prio"
    "S" "rl" "ospf" "p-ospf"
    "S" "rl" "ospf <1-65535>" "p-ospf"
    "S" "rl" "ospf <1-65535> router-id A.B.C.D" "p-ospf-id"
    "S" "rl" "undo ospf <1-65535>" "p-no-ospf"


    "S" "rl" "bgp <1-4294967295>" "bg-on"
    "S" "rl" "undo bgp" "bg-off-all"
    "S" "rl" "undo bgp <1-4294967295>" "bg-off"
    "B" "rl" "router-id A.B.C.D" "bg-id"
    "B" "rl" "undo router-id" "bg-no-id"
    "B" "rl" "undo router-id A.B.C.D" "bg-no-id"
    "B" "rl" "peer A.B.C.D as-number <1-4294967295>" "bg-peer"
    "B" "rl" "undo peer A.B.C.D" "bg-no-peer"
    "B" "rl" "peer A.B.C.D description LINE" "bg-desc"
    "B" "rl" "undo peer A.B.C.D description" "bg-no-desc"
    "B" "rl" "peer A.B.C.D ignore" "bg-shut"
    "B" "rl" "undo peer A.B.C.D ignore" "bg-no-shut"
    "B" "rl" "peer A.B.C.D ebgp-max-hop" "bg-hops"
    "B" "rl" "peer A.B.C.D ebgp-max-hop <1-255>" "bg-hops"
    "B" "rl" "undo peer A.B.C.D ebgp-max-hop" "bg-no-hops"
    "B" "rl" "peer A.B.C.D connect-interface IFACE" "bg-source"
    "B" "rl" "undo peer A.B.C.D connect-interface" "bg-no-source"
    "B" "rl" "peer A.B.C.D next-hop-local" "bg-self"
    "B" "rl" "undo peer A.B.C.D next-hop-local" "bg-no-self"
    "B" "rl" "peer A.B.C.D preferred-value <0-65535>" "bg-weight"
    "B" "rl" "undo peer A.B.C.D preferred-value" "bg-no-weight"
    "B" "rl" "peer A.B.C.D default-route-advertise" "bg-default"
    "B" "rl" "undo peer A.B.C.D default-route-advertise" "bg-no-default"
    "B" "rl" "network A.B.C.D" "bg-net-class"
    "B" "rl" "network A.B.C.D A.B.C.D" "bg-net"
    "B" "rl" "network A.B.C.D <0-32>" "bg-net-len"
    "B" "rl" "undo network A.B.C.D" "bg-no-net-class"
    "B" "rl" "undo network A.B.C.D A.B.C.D" "bg-no-net"
    "B" "rl" "undo network A.B.C.D <0-32>" "bg-no-net-len"
    "B" "rl" "import-route direct" "bg-connected"
    "B" "rl" "undo import-route direct" "bg-no-connected"
    "B" "rl" "import-route static" "bg-static"
    "B" "rl" "undo import-route static" "bg-no-static"
    "B" "rl" "import-route ospf <1-65535>" "bg-ospf"
    "B" "rl" "undo import-route ospf <1-65535>" "bg-no-ospf"
    "B" "rl" "ipv4-family unicast" "bg-af"
    "B" "rl" "address-family ipv4 unicast" "bg-af"
    "B" "rl" "address-family ipv4" "bg-af"
    "B" "rl" "peer A.B.C.D group WORD" "bg-join"
    "B" "rl" "undo peer A.B.C.D group" "bg-no-join"
    "B" "rl" "peer A.B.C.D enable" "bg-on-peer"
    "B" "rl" "undo peer A.B.C.D enable" "bg-no-on"
    "B" "rl" "peer A.B.C.D password simple LINE" "bg-key"
    "B" "rl" "peer A.B.C.D password cipher LINE" "bg-key"
    "B" "rl" "undo peer A.B.C.D password" "bg-no-key"
    "B" "rl" "peer A.B.C.D timer keepalive <0-21845> hold <0-65535>" "bg-timer"
    "B" "rl" "undo peer A.B.C.D timer" "bg-no-timer"
    "B" "rl" "peer A.B.C.D keep-all-routes" "bg-soft"
    "B" "rl" "undo peer A.B.C.D keep-all-routes" "bg-no-soft"
    "B" "rl" "peer A.B.C.D reflect-client" "bg-client"
    "B" "rl" "undo peer A.B.C.D reflect-client" "bg-no-client"
    "B" "rl" "peer A.B.C.D advertise-community" "bg-comm"
    "B" "rl" "undo peer A.B.C.D advertise-community" "bg-no-comm"
    "B" "rl" "peer A.B.C.D route-policy WORD import" "bg-min"
    "B" "rl" "undo peer A.B.C.D route-policy WORD import" "bg-no-min"
    "B" "rl" "peer A.B.C.D route-policy WORD export" "bg-mout"
    "B" "rl" "undo peer A.B.C.D route-policy WORD export" "bg-no-mout"
    "B" "rl" "peer A.B.C.D ip-prefix WORD import" "bg-pin"
    "B" "rl" "undo peer A.B.C.D ip-prefix WORD import" "bg-no-pin"
    "B" "rl" "peer A.B.C.D ip-prefix WORD export" "bg-pout"
    "B" "rl" "undo peer A.B.C.D ip-prefix WORD export" "bg-no-pout"
    "B" "rl" "peer A.B.C.D prefix-list WORD import" "bg-pin"
    "B" "rl" "undo peer A.B.C.D prefix-list WORD import" "bg-no-pin"
    "B" "rl" "peer A.B.C.D prefix-list WORD export" "bg-pout"
    "B" "rl" "undo peer A.B.C.D prefix-list WORD export" "bg-no-pout"
    "B" "rl" "group WORD" "bg-group"
    "B" "rl" "group WORD internal" "bg-group"
    "B" "rl" "group WORD external" "bg-group-ex"
    "B" "rl" "undo group WORD" "bg-no-group"
    "B" "rl" "peer WORD as-number <1-4294967295>" "bg-peer"
    "B" "rl" "undo peer WORD as-number" "bg-no-peer"
    "B" "rl" "peer WORD description LINE" "bg-desc"
    "B" "rl" "undo peer WORD description" "bg-no-desc"
    "B" "rl" "peer WORD ignore" "bg-shut"
    "B" "rl" "undo peer WORD ignore" "bg-no-shut"
    "B" "rl" "peer WORD ebgp-max-hop" "bg-hops"
    "B" "rl" "peer WORD ebgp-max-hop <1-255>" "bg-hops"
    "B" "rl" "undo peer WORD ebgp-max-hop" "bg-no-hops"
    "B" "rl" "peer WORD connect-interface IFACE" "bg-source"
    "B" "rl" "undo peer WORD connect-interface" "bg-no-source"
    "B" "rl" "peer WORD next-hop-local" "bg-self"
    "B" "rl" "undo peer WORD next-hop-local" "bg-no-self"
    "B" "rl" "peer WORD preferred-value <0-65535>" "bg-weight"
    "B" "rl" "undo peer WORD preferred-value" "bg-no-weight"
    "B" "rl" "peer WORD default-route-advertise" "bg-default"
    "B" "rl" "undo peer WORD default-route-advertise" "bg-no-default"
    "B" "rl" "peer WORD enable" "bg-on-peer"
    "B" "rl" "undo peer WORD enable" "bg-no-on"
    "B" "rl" "peer WORD password simple LINE" "bg-key"
    "B" "rl" "peer WORD password cipher LINE" "bg-key"
    "B" "rl" "undo peer WORD password" "bg-no-key"
    "B" "rl" "peer WORD timer keepalive <0-21845> hold <0-65535>" "bg-timer"
    "B" "rl" "undo peer WORD timer" "bg-no-timer"
    "B" "rl" "peer WORD keep-all-routes" "bg-soft"
    "B" "rl" "undo peer WORD keep-all-routes" "bg-no-soft"
    "B" "rl" "peer WORD reflect-client" "bg-client"
    "B" "rl" "undo peer WORD reflect-client" "bg-no-client"
    "B" "rl" "peer WORD advertise-community" "bg-comm"
    "B" "rl" "undo peer WORD advertise-community" "bg-no-comm"
    "B" "rl" "peer WORD route-policy WORD import" "bg-min"
    "B" "rl" "undo peer WORD route-policy WORD import" "bg-no-min"
    "B" "rl" "peer WORD route-policy WORD export" "bg-mout"
    "B" "rl" "undo peer WORD route-policy WORD export" "bg-no-mout"
    "B" "rl" "peer WORD ip-prefix WORD import" "bg-pin"
    "B" "rl" "undo peer WORD ip-prefix WORD import" "bg-no-pin"
    "B" "rl" "peer WORD ip-prefix WORD export" "bg-pout"
    "B" "rl" "undo peer WORD ip-prefix WORD export" "bg-no-pout"
    "B" "rl" "peer WORD prefix-list WORD import" "bg-pin"
    "B" "rl" "undo peer WORD prefix-list WORD import" "bg-no-pin"
    "B" "rl" "peer WORD prefix-list WORD export" "bg-pout"
    "B" "rl" "undo peer WORD prefix-list WORD export" "bg-no-pout"
    "B" "rl" "default ipv4-unicast" "bg-no-quiet"
    "B" "rl" "undo default ipv4-unicast" "bg-quiet"
    "B" "rl" "undo synchronization" "nothing"
    "B" "rl" "undo summary automatic" "nothing"
    "B" "rl" "timer keepalive <0-21845> hold <0-65535>" "bg-timers"
    "B" "rl" "undo timer" "bg-no-timers"
    "B" "rl" "aggregate A.B.C.D A.B.C.D" "bg-sum"
    "B" "rl" "aggregate A.B.C.D A.B.C.D detail-suppressed" "bg-sum-only"
    "B" "rl" "undo aggregate A.B.C.D A.B.C.D" "bg-no-sum"
    "B" "rl" "aggregate A.B.C.D <0-32>" "bg-sum-len"
    "B" "rl" "aggregate A.B.C.D <0-32> detail-suppressed" "bg-sum-len-only"
    "B" "rl" "undo aggregate A.B.C.D <0-32>" "bg-no-sum-len"
    "S" "rl" "ip ip-prefix WORD permit A.B.C.D <0-32>" "ru-pl-pm"
    "S" "rl" "ip ip-prefix WORD permit A.B.C.D <0-32> less-equal <0-32>" "ru-pl-pml"
    "S" "rl" "ip ip-prefix WORD permit A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-pmg"
    "S" "rl" "ip ip-prefix WORD permit A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-pmgl"
    "S" "rl" "ip ip-prefix WORD deny A.B.C.D <0-32>" "ru-pl-dm"
    "S" "rl" "ip ip-prefix WORD deny A.B.C.D <0-32> less-equal <0-32>" "ru-pl-dml"
    "S" "rl" "ip ip-prefix WORD deny A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-dmg"
    "S" "rl" "ip ip-prefix WORD deny A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-dmgl"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> permit A.B.C.D <0-32>" "ru-pl-psm"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> permit A.B.C.D <0-32> less-equal <0-32>" "ru-pl-psml"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> permit A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-psmg"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> permit A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-psmgl"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> deny A.B.C.D <0-32>" "ru-pl-dsm"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> deny A.B.C.D <0-32> less-equal <0-32>" "ru-pl-dsml"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> deny A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-dsmg"
    "S" "rl" "ip ip-prefix WORD index <1-4294967295> deny A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-dsmgl"
    "S" "rl" "undo ip ip-prefix WORD" "ru-no-pl"
    "S" "rl" "undo ip ip-prefix WORD index <1-4294967295>" "ru-no-pl-s"
    "USIVRALDBXKTYZWM689" "rl" "display ip ip-prefix" "rs-prefix"
    "USIVRALDBXKTYZWM689" "rl" "display ip ip-prefix WORD" "rs-prefix"
    "S" "rl" "ip prefix-list WORD permit A.B.C.D <0-32>" "ru-pl-pm"
    "S" "rl" "ip prefix-list WORD permit A.B.C.D <0-32> less-equal <0-32>" "ru-pl-pml"
    "S" "rl" "ip prefix-list WORD permit A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-pmg"
    "S" "rl" "ip prefix-list WORD permit A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-pmgl"
    "S" "rl" "ip prefix-list WORD deny A.B.C.D <0-32>" "ru-pl-dm"
    "S" "rl" "ip prefix-list WORD deny A.B.C.D <0-32> less-equal <0-32>" "ru-pl-dml"
    "S" "rl" "ip prefix-list WORD deny A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-dmg"
    "S" "rl" "ip prefix-list WORD deny A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-dmgl"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> permit A.B.C.D <0-32>" "ru-pl-psm"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> permit A.B.C.D <0-32> less-equal <0-32>" "ru-pl-psml"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> permit A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-psmg"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> permit A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-psmgl"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> deny A.B.C.D <0-32>" "ru-pl-dsm"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> deny A.B.C.D <0-32> less-equal <0-32>" "ru-pl-dsml"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> deny A.B.C.D <0-32> greater-equal <0-32>" "ru-pl-dsmg"
    "S" "rl" "ip prefix-list WORD index <1-4294967295> deny A.B.C.D <0-32> greater-equal <0-32> less-equal <0-32>" "ru-pl-dsmgl"
    "S" "rl" "undo ip prefix-list WORD" "ru-no-pl"
    "S" "rl" "undo ip prefix-list WORD index <1-4294967295>" "ru-no-pl-s"
    "USIVRALDBXKTYZWM689" "rl" "display ip prefix-list" "rs-prefix"
    "USIVRALDBXKTYZWM689" "rl" "display ip prefix-list WORD" "rs-prefix"
    "S" "rl" "route-policy WORD permit node <0-65535>" "ru-map-p"
    "S" "rl" "route-policy WORD deny node <0-65535>" "ru-map-d"
    "S" "rl" "undo route-policy WORD" "ru-no-map"
    "S" "rl" "undo route-policy WORD node <0-65535>" "ru-no-map-s"
    "M" "rl" "if-match acl WORD" "ru-list"
    "M" "rl" "undo if-match acl" "ru-no-list"
    "M" "rl" "if-match ip-prefix WORD" "ru-prefix"
    "M" "rl" "undo if-match ip-prefix" "ru-no-prefix"
    "M" "rl" "if-match ip address acl WORD" "ru-list"
    "M" "rl" "undo if-match ip address acl" "ru-no-list"
    "M" "rl" "if-match ip address prefix-list WORD" "ru-prefix"
    "M" "rl" "undo if-match ip address prefix-list" "ru-no-prefix"
    "M" "rl" "apply local-preference <0-4294967295>" "ru-pref"
    "M" "rl" "undo apply local-preference" "ru-no-pref"
    "M" "rl" "apply cost <0-4294967295>" "ru-med"
    "M" "rl" "undo apply cost" "ru-no-med"
    "M" "rl" "apply preferred-value <0-65535>" "ru-weight"
    "M" "rl" "undo apply preferred-value" "ru-no-weight"
    "M" "rl" "apply as-path LINE" "ru-path"
    "M" "rl" "undo apply as-path" "ru-no-path"
    "M" "rl" "apply ip-address next-hop A.B.C.D" "ru-hop"
    "M" "rl" "undo apply ip-address next-hop" "ru-no-hop"
    "M" "rl" "apply next-hop A.B.C.D" "ru-hop"
    "M" "rl" "undo apply next-hop" "ru-no-hop"
    "USIVRALDBXKTYZWM689" "rl" "display route-policy" "rs-map"
    "USIVRALDBXKTYZWM689" "rl" "display route-policy WORD" "rs-map"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer A.B.C.D" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer A.B.C.D verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4 verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4 unicast verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4 A.B.C.D verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4 unicast A.B.C.D verbose" "db-nei"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4 unicast" "db-sum"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table A.B.C.D" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table A.B.C.D <0-32>" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table peer A.B.C.D advertised-routes" "db-adv"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table peer A.B.C.D received-routes" "db-rec"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 A.B.C.D" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 A.B.C.D <0-32>" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 peer A.B.C.D advertised-routes" "db-adv"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 peer A.B.C.D received-routes" "db-rec"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 unicast A.B.C.D" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 unicast A.B.C.D <0-32>" "db-net"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 unicast peer A.B.C.D advertised-routes" "db-adv"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 unicast peer A.B.C.D received-routes" "db-rec"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4 unicast" "db-table"
    "U" "rl" "reset bgp all" "nothing"
    "U" "rl" "reset bgp A.B.C.D" "nothing"
    "U" "rl" "reset bgp all ipv4" "nothing"
    "U" "rl" "reset bgp all ipv4 unicast" "nothing"
    "U" "rl" "reset bgp A.B.C.D ipv4" "nothing"
    "U" "rl" "reset bgp A.B.C.D ipv4 unicast" "nothing"
    "U" "rl" "refresh bgp all import" "nothing"
    "U" "rl" "refresh bgp all export" "nothing"
    "U" "rl" "refresh bgp all import ipv4" "nothing"
    "U" "rl" "refresh bgp all export ipv4" "nothing"
    "U" "rl" "refresh bgp all import ipv4 unicast" "nothing"
    "U" "rl" "refresh bgp all export ipv4 unicast" "nothing"
    "U" "rl" "refresh bgp A.B.C.D import" "nothing"
    "U" "rl" "refresh bgp A.B.C.D export" "nothing"
    "U" "rl" "refresh bgp A.B.C.D import ipv4" "nothing"
    "U" "rl" "refresh bgp A.B.C.D export ipv4" "nothing"
    "U" "rl" "refresh bgp A.B.C.D import ipv4 unicast" "nothing"
    "U" "rl" "refresh bgp A.B.C.D export ipv4 unicast" "nothing"
    "S" "" "lldp enable" "ll-on"
    "S" "" "undo lldp enable" "ll-off"
    "I" "" "lldp enable" "ll-both"
    "I" "" "undo lldp enable" "ll-none"
    "I" "" "lldp admin-status tx" "ll-only-tx"
    "I" "" "lldp admin-status rx" "ll-only-rx"
    "I" "" "lldp admin-status txrx" "ll-both"
    "I" "" "undo lldp admin-status" "ll-both"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor" "ls-detail"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor brief" "ls-near"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor interface IFACE" "ls-detail"
    "USIVRALDBXKTYZWM689" "" "display lldp local" "ls-all"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer" "db-sum"
    "USIVRALDBXKTYZWM689" "rl" "display bgp peer ipv4" "db-sum"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table" "db-table"
    "USIVRALDBXKTYZWM689" "rl" "display bgp routing-table ipv4" "db-table"
    "USIVRALDBXKTYZWM689" "rl" "display ip routing-table protocol bgp" "d-route-b"
    "USIVRALDBXKTYZWM689" "" "display ipv6 interface brief" "s6-brief"
    "USIVRALDBXKTYZWM689" "" "display ipv6 interface" "s6-if"
    "USIVRALDBXKTYZWM689" "" "display ipv6 interface IFACE" "s6-if"
    "USIVRALDBXKTYZWM689" "" "display ipv6 routing-table" "s6-route"
    "USIVRALDBXKTYZWM689" "" "display ipv6 neighbors" "s6-near"
    "USIVRALDBXKTYZWM689" "" "display ipv6 neighbors all" "s6-near"
    "USIVRALDBXKTYZWM689" "rl" "display ospfv3 peer" "s6-ospf-near"
    "USIVRALDBXKTYZWM689" "" "tracert ipv6 X:X::X" "s6-trace"
    "USIVRALDBXKTYZWM689" "" "tracert X:X::X" "s6-trace"
    "U" "" "reset ipv6 neighbors" "s6-clear"
    "U" "" "reset ipv6 neighbors all" "s6-clear"
    "S" "rl" "ipv6" "v6-routing"
    "S" "rl" "undo ipv6" "v6-no-routing"
    "S" "" "ipv6 route-static X:X::X <0-128> X:X::X" "v6-pair-v"
    "S" "" "ipv6 route-static X:X::X <0-128> X:X::X preference <1-255>" "v6-pair-vd"
    "S" "" "undo ipv6 route-static X:X::X <0-128> X:X::X" "v6-no-pair-v"
    "S" "" "undo ipv6 route-static X:X::X <0-128> X:X::X preference <1-255>" "v6-no-pair-vd"
    "S" "" "ipv6 route-static X:X::X <0-128> IFACE" "v6-pair-o"
    "S" "" "ipv6 route-static X:X::X <0-128> IFACE preference <1-255>" "v6-pair-od"
    "S" "" "undo ipv6 route-static X:X::X <0-128> IFACE" "v6-no-pair-o"
    "S" "" "undo ipv6 route-static X:X::X <0-128> IFACE preference <1-255>" "v6-no-pair-od"
    "S" "" "ipv6 route-static X:X::X <0-128> IFACE X:X::X" "v6-pair-ov"
    "S" "" "ipv6 route-static X:X::X <0-128> IFACE X:X::X preference <1-255>" "v6-pair-ovd"
    "S" "" "undo ipv6 route-static X:X::X <0-128> IFACE X:X::X" "v6-no-pair-ov"
    "S" "" "undo ipv6 route-static X:X::X <0-128> IFACE X:X::X preference <1-255>" "v6-no-pair-ovd"
    "S" "" "undo ipv6 route-static X:X::X <0-128>" "v6-no-pair-"
    "S" "rl" "ospfv3" "v6-ospf"
    "S" "rl" "ospfv3 <1-65535>" "v6-ospf"
    "S" "rl" "undo ospfv3 <1-65535>" "v6-no-ospf"
    "X" "" "router-id A.B.C.D" "v6x-id"
    "X" "" "undo router-id" "v6x-no-id"
    "X" "" "undo router-id A.B.C.D" "v6x-no-id"
    "X" "" "default-route-advertise" "v6x-default"
    "X" "" "default-route-advertise always" "v6x-always"
    "X" "" "undo default-route-advertise" "v6x-no-default"
    "X" "" "import-route static" "v6x-static"
    "X" "" "undo import-route static" "v6x-no-static"
    "X" "" "import-route direct" "v6x-connected"
    "X" "" "undo import-route direct" "v6x-no-connected"
    "I" "" "ipv6 enable" "v6i-on"
    "I" "" "undo ipv6 enable" "v6i-no-on"
    "I" "" "ipv6 address X:X::X/N" "v6i-addr"
    "I" "" "ipv6 address X:X::X <1-128>" "v6i-addr"
    "I" "" "undo ipv6 address X:X::X/N" "v6i-no-addr"
    "I" "" "undo ipv6 address X:X::X <1-128>" "v6i-no-addr"
    "I" "" "ipv6 address X:X::X/N eui-64" "v6i-eui"
    "I" "" "undo ipv6 address X:X::X/N eui-64" "v6i-no-eui"
    "I" "" "ipv6 address X:X::X link-local" "v6i-local"
    "I" "" "undo ipv6 address X:X::X link-local" "v6i-no-local"
    "I" "" "ipv6 address auto link-local" "v6i-on"
    "I" "" "undo ipv6 address auto link-local" "v6i-no-on"
    "I" "" "ipv6 address auto global" "v6i-auto"
    "I" "" "undo ipv6 address auto global" "v6i-no-auto"
    "I" "" "undo ipv6 address" "v6i-none"
    "I" "rl" "undo ipv6 nd ra halt" "v6i-speak"
    "I" "rl" "ipv6 nd ra halt" "v6i-quiet"
    "I" "rl" "ospfv3 <1-65535> area <0-4294967295>" "v6i-area"
    "I" "rl" "ospfv3 <1-65535> area A.B.C.D" "v6i-area"
    "I" "rl" "undo ospfv3 <1-65535> area <0-4294967295>" "v6i-no-area"
    "I" "rl" "undo ospfv3 <1-65535> area A.B.C.D" "v6i-no-area"
    "I" "rl" "ospfv3 <1-65535> silent" "v6i-ifquiet"
    "I" "rl" "undo ospfv3 <1-65535> silent" "v6i-no-ifquiet"
    "I" "rl" "ospfv3 cost <1-65535>" "v6i-cost"
    "I" "rl" "undo ospfv3 cost" "v6i-no-cost"
    "I" "rl" "undo ospfv3 cost <1-65535>" "v6i-no-cost"
    "USIVRALDBXKTYZWM689" "rl" "display vrrp" "dv-vrrp"
    "USIVRALDBXKTYZWM689" "rl" "display vrrp brief" "dv-vrrp-brief"
    "I" "rl" "vrrp vrid <1-255> virtual-ip A.B.C.D" "vr-ip"
    "I" "rl" "undo vrrp vrid <1-255> virtual-ip" "vr-no-ip"
    "I" "rl" "undo vrrp vrid <1-255> virtual-ip A.B.C.D" "vr-no-ip"
    "I" "rl" "vrrp vrid <1-255> priority <1-254>" "vr-prio"
    "I" "rl" "undo vrrp vrid <1-255> priority" "vr-no-prio"
    "I" "rl" "vrrp vrid <1-255> preempt-mode" "vr-preempt"
    "I" "rl" "vrrp vrid <1-255> preempt-mode disable" "vr-no-preempt"
    "I" "rl" "undo vrrp vrid <1-255> preempt-mode" "vr-no-preempt"
    "I" "rl" "undo vrrp vrid <1-255>" "vr-no-group"
    "I" "rl" "tunnel-protocol gre" "tn-gre"
    "I" "rl" "tunnel-protocol ipsec" "tn-ipsec"
    "I" "rl" "undo tunnel-protocol" "tn-no-mode"
    "I" "rl" "source A.B.C.D" "tn-src"
    "I" "rl" "source IFACE" "tn-src-if"
    "I" "rl" "undo source" "tn-no-src"
    "I" "rl" "destination A.B.C.D" "tn-dst"
    "I" "rl" "undo destination" "tn-no-dst"
    "I" "rl" "ipsec profile WORD" "tn-guard"
    "I" "rl" "undo ipsec profile" "tn-no-guard"
    "I" "rl" "undo ipsec profile WORD" "tn-no-guard"
    "S" "rl" "ike proposal <1-99>" "vp-ike"
    "S" "rl" "undo ike proposal <1-99>" "vp-no-ike"
    "S" "rl" "ike peer WORD" "vp-peer"
    "S" "rl" "undo ike peer WORD" "vp-no-peer"
    "S" "rl" "ipsec proposal WORD" "vp-set"
    "S" "rl" "undo ipsec proposal WORD" "vp-no-set"
    "S" "rl" "ipsec profile WORD" "vp-profile"
    "S" "rl" "undo ipsec profile WORD" "vp-no-profile"
    "K" "rl" "encryption-algorithm WORD" "vk-enc"
    "K" "rl" "authentication-algorithm WORD" "vk-hash"
    "K" "rl" "authentication-method pre-share" "nothing"
    "K" "rl" "integrity-algorithm LINE" "nothing"
    "K" "rl" "prf LINE" "nothing"
    "K" "rl" "dh WORD" "vk-group"
    "K" "rl" "sa duration <60-604800>" "nothing"
    "T" "rl" "transform esp" "nothing"
    "T" "rl" "encapsulation-mode transport" "vt-transport"
    "T" "rl" "encapsulation-mode tunnel" "vt-tunnel"
    "T" "rl" "undo encapsulation-mode" "vt-tunnel"
    "T" "rl" "esp encryption-algorithm WORD" "vt-enc"
    "T" "rl" "esp authentication-algorithm WORD" "vt-hash"
    "Z" "rl" "version <1-2>" "vz-version"
    "Z" "rl" "undo version <1-2>" "vz-no-version"
    "Z" "rl" "pre-shared-key cipher WORD" "vz-key"
    "Z" "rl" "pre-shared-key simple WORD" "vz-key"
    "Z" "rl" "undo pre-shared-key" "vz-no-key"
    "Z" "rl" "ike-proposal <1-99>" "vz-ike"
    "Z" "rl" "undo ike-proposal" "vz-no-ike"
    "Z" "rl" "remote-address A.B.C.D" "vz-to"
    "Z" "rl" "undo remote-address" "vz-no-to"
    "Y" "rl" "ike-peer WORD" "vy-peer"
    "Y" "rl" "undo ike-peer" "vy-no-peer"
    "Y" "rl" "proposal WORD" "vy-set"
    "Y" "rl" "undo proposal" "vy-no-set"
    "Y" "rl" "pfs WORD" "vy-pfs"
    "Y" "rl" "undo pfs" "vy-no-pfs"
    "USIVRALDBXKTYZWM689" "rl" "display ike sa" "vs-ike"
    "USIVRALDBXKTYZWM689" "rl" "display ipsec sa" "vs-esp"

    "R" "rl" "area <0-4294967295>" "p-area"
    "R" "rl" "area A.B.C.D" "p-area"
    "R" "rl" "undo area <0-4294967295>" "p-no-area"
    "R" "rl" "undo area A.B.C.D" "p-no-area"
    "R" "rl" "silent-interface IFACE" "p-quiet"
    "R" "rl" "silent-interface all" "p-quiet-all"
    "R" "rl" "undo silent-interface IFACE" "p-no-quiet"
    "R" "rl" "undo silent-interface all" "p-no-quiet-all"
    "R" "rl" "default-route-advertise" "p-default"
    "R" "rl" "default-route-advertise always" "p-default-always"
    "R" "rl" "undo default-route-advertise" "p-no-default"
    "R" "rl" "import-route static" "p-static"
    "R" "rl" "undo import-route static" "p-no-static"
    "R" "rl" "import-route direct" "p-connected"
    "R" "rl" "undo import-route direct" "p-no-connected"

    "S" "" "acl <2000-3999>" "acl-num"
    "S" "" "acl number <2000-3999>" "acl-num"
    "S" "" "acl name WORD <2000-3999>" "acl-name"
    "S" "" "acl name WORD" "acl-name-only"
    "S" "" "undo acl <2000-3999>" "acl-no"
    "S" "" "undo acl number <2000-3999>" "acl-no"
    "S" "" "undo acl name WORD" "acl-no"
    "L" "" "rule LINE" "acl-rule"
    "L" "" "rule <0-4294967294> LINE" "acl-rule-seq"
    "L" "" "undo rule <0-4294967294>" "acl-no-seq"
    "I" "" "traffic-filter inbound acl <2000-3999>" "acl-in"
    "I" "" "traffic-filter outbound acl <2000-3999>" "acl-out"
    "I" "" "traffic-filter inbound acl name WORD" "acl-in"
    "I" "" "traffic-filter outbound acl name WORD" "acl-out"
    "I" "" "undo traffic-filter inbound" "acl-no-in"
    "I" "" "undo traffic-filter outbound" "acl-no-out"
    "USIVRALDBXKTYZWM689" "" "display acl all" "acl-show"
    "S" "" "dhcp enable" "sv-on"
    "S" "" "undo dhcp enable" "sv-off"
    "S" "" "ip pool WORD" "sv-pool"
    "S" "" "undo ip pool WORD" "sv-no-pool"
    "D" "" "network A.B.C.D mask A.B.C.D" "sv-net"
    "D" "" "network A.B.C.D mask <8-30>" "sv-net"
    "D" "" "undo network" "sv-no-net"
    "D" "" "gateway-list A.B.C.D" "sv-gw"
    "D" "" "undo gateway-list" "sv-no-gw"
    "D" "" "undo gateway-list A.B.C.D" "sv-no-gw"
    "D" "" "dns-list A.B.C.D" "sv-dns"
    "D" "" "dns-list A.B.C.D A.B.C.D" "sv-dns"
    "D" "" "undo dns-list" "sv-no-dns"
    "D" "" "excluded-ip-address A.B.C.D" "sv-skip"
    "D" "" "excluded-ip-address A.B.C.D A.B.C.D" "sv-skip"
    "D" "" "undo excluded-ip-address A.B.C.D" "sv-no-skip"
    "D" "" "undo excluded-ip-address A.B.C.D A.B.C.D" "sv-no-skip"
    "D" "" "lease day <0-999>" "nothing"
    "D" "" "domain-name WORD" "nothing"
    "I" "" "dhcp select global" "sv-serve"
    "I" "" "undo dhcp select global" "sv-no-serve"
    "I" "" "dhcp select relay" "sv-select-relay"
    "I" "" "undo dhcp select relay" "sv-no-relays"
    "I" "" "dhcp relay server-ip A.B.C.D" "sv-relay"
    "I" "" "undo dhcp relay server-ip A.B.C.D" "sv-no-relay"
    "I" "" "eth-trunk <1-128>" "lg-join"
    "I" "" "undo eth-trunk" "lg-no"
    "I" "" "undo eth-trunk <1-128>" "lg-no"
    "I" "" "trunkport IFACE" "lg-take"
    "I" "" "mode lacp" "lg-lacp"
    "I" "" "mode lacp-static" "lg-lacp"
    "I" "" "mode manual load-balance" "lg-static"
    "I" "" "undo mode" "lg-static"
    "USIVRALDBXKTYZWM689" "" "display eth-trunk" "ld-show"
    "USIVRALDBXKTYZWM689" "" "display eth-trunk <1-128>" "ld-show"
    "I" "rl" "nat server global A.B.C.D inside A.B.C.D" "dr-1"
    "I" "rl" "undo nat server global A.B.C.D inside A.B.C.D" "dr-no-1"
    "I" "rl" "nat server protocol tcp global A.B.C.D <1-65535> inside A.B.C.D <1-65535>" "dr-t"
    "I" "rl" "nat server protocol tcp global current-interface <1-65535> inside A.B.C.D <1-65535>" "dr-ti"
    "I" "rl" "nat server protocol udp global A.B.C.D <1-65535> inside A.B.C.D <1-65535>" "dr-u"
    "I" "rl" "nat server protocol udp global current-interface <1-65535> inside A.B.C.D <1-65535>" "dr-ui"
    "I" "rl" "undo nat server protocol tcp global A.B.C.D <1-65535> inside A.B.C.D <1-65535>" "dr-no-t"
    "I" "rl" "undo nat server protocol tcp global current-interface <1-65535> inside A.B.C.D <1-65535>" "dr-no-ti"
    "I" "rl" "undo nat server protocol udp global A.B.C.D <1-65535> inside A.B.C.D <1-65535>" "dr-no-u"
    "I" "rl" "undo nat server protocol udp global current-interface <1-65535> inside A.B.C.D <1-65535>" "dr-no-ui"
    "USIVRALDBXKTYZWM689" "rl" "display nat server" "dr-show"
    "I" "rl" "nat outbound <2000-3999>" "sv-out"
    "I" "rl" "undo nat outbound <2000-3999>" "sv-no-out"
    "USIVRALDBXKTYZWM689" "" "display ip pool" "sv-show-pool"
    "USIVRALDBXKTYZWM689" "" "display ip pool name WORD used" "sv-show-lease"
    "USIVRALDBXKTYZWM689" "rl" "display nat session all" "sv-show-nat"
    "U" "" "reset ip pool" "sv-clear-lease"
    "U" "rl" "reset nat session all" "sv-clear-nat"
    "USIVRALDBXKTYZWM689" "" "display acl <2000-3999>" "acl-show"
    "USIVRALDBXKTYZWM689" "" "display acl name WORD" "acl-show"
    "A" "rl" "network A.B.C.D A.B.C.D" "p-net"
    "A" "rl" "undo network A.B.C.D A.B.C.D" "p-no-net"

    "V" "sl" "description LINE" "v-desc"
    "V" "sl" "undo description" "v-no-desc"
    "V" "sl" "name LINE" "v-desc"
    "V" "sl" "undo name" "v-no-desc"
    "V" "sl" "port LINE" "v-port"

    "I" "" "description LINE" "desc"
    "I" "" "undo description" "no-desc"
    "I" "" "shutdown" "shut"
    "I" "" "undo shutdown" "no-shut"
    "I" "" "ip address A.B.C.D MASK" "addr"
    "I" "" "ip address A.B.C.D MASK sub" "addr-sub"
    "I" "" "undo ip address" "no-addr"
    "I" "" "undo ip address A.B.C.D MASK" "no-addr-one"
    "I" "" "undo ip address A.B.C.D MASK sub" "no-addr-sub"
    "I" "" "negotiation auto" "auto"
    "I" "" "undo negotiation auto" "nothing"
    "I" "" "speed <10-1000>" "speed"
    "I" "" "undo speed" "no-speed"
    "I" "" "duplex full" "full"
    "I" "" "duplex half" "half"
    "I" "" "undo duplex" "no-duplex"
    "I" "r" "dot1q termination vid <1-4094>" "dot1q"
    "I" "r" "undo dot1q termination vid <1-4094>" "no-dot1q"
    "I" "r" "arp broadcast enable" "nothing"
    "I" "l" "portswitch" "l2"
    "I" "l" "undo portswitch" "l3"
    "I" "sl" "port link-type access" "p-access"
    "I" "sl" "port link-type trunk" "p-trunk"
    "I" "sl" "port link-type hybrid" "p-hybrid"
    "I" "sl" "undo port link-type" "p-hybrid"
    "I" "sl" "port default vlan <1-4094>" "p-vlan"
    "I" "sl" "undo port default vlan" "no-p-vlan"
    "I" "sl" "port trunk allow-pass vlan LINE" "t-allow"
    "I" "sl" "undo port trunk allow-pass vlan LINE" "t-deny"
    "I" "sl" "port trunk pvid vlan <1-4094>" "t-pvid"
    "I" "sl" "undo port trunk pvid vlan" "no-t-pvid"
    "I" "sl" "port hybrid tagged vlan LINE" "h-tag"
    "I" "sl" "port hybrid untagged vlan LINE" "h-untag"
    "I" "sl" "undo port hybrid vlan LINE" "h-none"
    "I" "sl" "port hybrid pvid vlan <1-4094>" "h-pvid"
    "I" "sl" "undo port hybrid pvid vlan" "no-h-pvid"
    "I" "sl" "stp cost <1-200000000>" "p-stp-cost"
    "I" "sl" "undo stp cost" "p-no-stp-cost"
    "I" "sl" "stp port priority <0-240>" "p-port-prio"
    "I" "sl" "undo stp port priority" "p-no-port-prio"
    "I" "sl" "stp edged-port enable" "p-edge"
    "I" "sl" "stp edged-port disable" "p-no-edge"
    "I" "sl" "undo stp edged-port" "p-no-edge"
    "I" "rl" "ospf cost <1-65535>" "p-if-cost"
    "I" "rl" "undo ospf cost" "p-if-no-cost"
    "I" "rl" "ospf dr-priority <0-255>" "p-if-prio"
    "I" "rl" "undo ospf dr-priority" "p-if-no-prio"
    "I" "rl" "ospf enable area <0-4294967295>" "p-if-area1"
    "I" "rl" "ospf enable area A.B.C.D" "p-if-area1"
    "I" "rl" "ospf enable <1-65535> area <0-4294967295>" "p-if-area"
    "I" "rl" "ospf enable <1-65535> area A.B.C.D" "p-if-area"
    "I" "rl" "undo ospf enable <1-65535> area <0-4294967295>" "p-if-no-area"
    "I" "rl" "undo ospf enable <1-65535> area A.B.C.D" "p-if-no-area"
};

/// Commands of real devices that this version does not simulate, by the view they start in.
static LATER: &[(&str, &str)] = &[
    ("U", "debugging undebugging startup copy delete dir ftp telnet stelnet tftp clock schedule license patch compare format mkdir move rename lock language-mode"),
    ("S", "aaa acl arp bfd bridge clock cluster dhcp dns domain drop-profile error-down firewall ftp gvrp http icmp igmp ip ipsec ipv6 isis lacp \
           local-user loopback-detect mac-address mpls multicast nat ndp ntdp ntp-service observe-port ospf ospfv3 pki pppoe-server qos radius-server \
           rip router rsa smart-link snmp-agent ssh stack stelnet stp super telnet time-range traffic tunnel user-interface vrrp wlan set undo"),
    ("I", "arp bfd bpdu combo dhcp dialer dns eth-trunk gvrp igmp ip ipsec ipv6 isis jumboframe loopback-detect mac-address mpls mtu nat ospf pim \
           port port-isolate port-security pppoe-client qos rip single-fiber smart-link statistic storm-control stp traffic-filter traffic-limit \
           traffic-policy traffic-secure tunnel-protocol vrrp eee trust undo"),
    ("R", "asbr-summary bandwidth-reference bfd default filter filter-policy frr graceful-restart import-route lsa-arrival-interval maximum \
           nexthop peer preference retransmission-limit spf-schedule-interval stub-router undo vlink-peer"),
    ("A", "abr-summary authentication-mode default-cost filter nssa stub vlink-peer undo"),
    ("V", "igmp-snooping mac-address mux-vlan statistic arp dhcp undo"),
];

/// Views whose lines belong to them: how they are opened, and what the prompt shows.
static SECTIONS: &[(&str, &str)] = &[
    ("aaa", "aaa"),
    ("acl", "acl"),
    ("rip", "rip"),
    ("isis", "isis"),
    ("ip pool", "ip-pool"),
    ("user-interface", "ui"),
    ("firewall zone", "zone"),
    ("nat address-group", "nat"),
    ("traffic classifier", "classifier"),
    ("traffic behavior", "behavior"),
    ("traffic policy", "trafficpolicy"),
    ("wlan", "wlan"),
    ("stp region-configuration", "mst-region"),
];

/// What can be set at a peer on a real device but not here.
const PEER_LATER: &str = "allow-as-loop as-path-filter bfd fake-as filter-policy public-as-only \
                          route-limit tracking valid-ttl-hops";
const DISPLAY_LATER: &str = "aaa acl alarm arp bfd bgp bridge cpu-usage current device dhcp diagnostic-information dns elabel environment esn eth-trunk fan fib \
    firewall http icmp igmp interface ip ipsec ipv6 isis lacp license local-user mac-address memory-usage mpls multicast nat ntp-service \
    ospf patch pki port power qos rip router rsa schedule snmp-agent ssh stack startup stp tcp telnet temperature traffic transceiver \
    trapbuffer udp user-interface users vlan vrrp wlan";

fn letter(at: &At) -> char {
    match at {
        At::Kin(..) => 'S',
        At::User | At::Priv => 'U',
        At::Config | At::Skip(_) => 'S',
        At::If(_) => 'I',
        At::Vlan(_) => 'V',
        At::Router(_) => 'R',
        At::Bgp(_) => 'B',
        At::Ospf6(_) => 'X',
        At::Gate(..) => 'I',
        At::Vpn(c, _) => *c,
        At::Igp(p, _) => crate::igp::letter(*p),
        At::Area(..) => 'A',
        At::Acl(_) => 'L',
        At::Pool(_) => 'D',
        At::Map(..) => 'M',
        At::Acl6(_) => '9',
    }
}

/// What HPE Comware says differently, and what it does not have.
static COMWARE: &[Cmd] = crate::commands! {
    "S" "" "lldp global enable" "ll-on"
    "S" "" "undo lldp global enable" "ll-off"
    "I" "" "lldp enable" "ll-both"
    "I" "" "undo lldp enable" "ll-none"
    "I" "" "lldp admin-status disable" "ll-none"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor-information" "ls-detail"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor-information list" "ls-near"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor-information verbose" "ls-detail"
    "USIVRALDBXKTYZWM689" "" "display lldp neighbor-information interface IFACE" "ls-detail"
    "USIVRALDBXKTYZWM689" "" "display lldp status" "ls-all"
    "USIVRALDBXKTYZWM689" "" "display lldp local-information" "ls-all"
    "I" "" "ipv6 address auto" "v6i-auto"
    "SIVRALDBXKTYZW68" "rl" "interface IFACE mode gre" "tm-gre"
    "SIVRALDBXKTYZW68" "rl" "interface IFACE mode ipsec" "tm-ipsec"
    "I" "rl" "tunnel protection ipsec profile WORD" "tn-guard"
    "I" "rl" "undo tunnel protection ipsec profile" "tn-no-guard"
    "S" "rl" "ike proposal <1-65535>" "vp-ike"
    "S" "rl" "undo ike proposal <1-65535>" "vp-no-ike"
    "S" "rl" "ike keychain WORD" "vp-chain"
    "S" "rl" "undo ike keychain WORD" "vp-no-chain"
    "S" "rl" "ike profile WORD" "vp-peer"
    "S" "rl" "undo ike profile WORD" "vp-no-peer"
    "S" "rl" "ipsec transform-set WORD" "vp-set"
    "S" "rl" "undo ipsec transform-set WORD" "vp-no-set"
    "S" "rl" "ipsec profile WORD isakmp" "vp-profile"
    "S" "rl" "ipsec profile WORD" "vp-profile"
    "S" "rl" "undo ipsec profile WORD" "vp-no-profile"
    "W" "rl" "pre-shared-key address A.B.C.D A.B.C.D key simple WORD" "vw-key"
    "W" "rl" "pre-shared-key address A.B.C.D A.B.C.D key cipher WORD" "vw-key"
    "W" "rl" "pre-shared-key address A.B.C.D key simple WORD" "vw-key"
    "W" "rl" "undo pre-shared-key address A.B.C.D" "vw-no-key"
    "Z" "rl" "keychain WORD" "vz-chain"
    "Z" "rl" "undo keychain" "vz-no-chain"
    "Z" "rl" "undo keychain WORD" "vz-no-chain"
    "Z" "rl" "proposal <1-65535>" "vz-ike"
    "Z" "rl" "undo proposal" "vz-no-ike"
    "Z" "rl" "match remote identity address A.B.C.D" "vz-to"
    "Z" "rl" "match remote identity address A.B.C.D A.B.C.D" "vz-to"
    "Z" "rl" "undo match remote identity address A.B.C.D" "vz-no-to"
    "Y" "rl" "transform-set WORD" "vy-set"
    "Y" "rl" "undo transform-set" "vy-no-set"
    "Y" "rl" "ike-profile WORD" "vy-peer"
    "Y" "rl" "undo ike-profile" "vy-no-peer"
    "I" "" "undo ipv6 address auto" "v6i-no-auto"
    "S" "" "acl advanced <3000-3999>" "acl-num"
    "S" "" "acl basic <2000-2999>" "acl-num"
    "S" "" "acl advanced name WORD" "acl-ext"
    "S" "" "acl basic name WORD" "acl-std"
    "S" "" "undo acl advanced <3000-3999>" "acl-no"
    "S" "" "undo acl basic <2000-2999>" "acl-no"
    "S" "" "undo acl advanced name WORD" "acl-no"
    "S" "" "undo acl basic name WORD" "acl-no"
    "I" "" "port link-aggregation group <1-128>" "lg-join"
    "I" "" "undo port link-aggregation group" "lg-no"
    "I" "" "link-aggregation mode dynamic" "lg-lacp"
    "I" "" "undo link-aggregation mode" "lg-static"
    "USIVRALDBXKTYZWM689" "" "display link-aggregation summary" "ld-show"
    "USIVRALDBXKTYZWM689" "" "display link-aggregation verbose" "ld-show"
    "I" "" "packet-filter <2000-3999> inbound" "acl-in"
    "I" "" "packet-filter <2000-3999> outbound" "acl-out"
    "I" "" "packet-filter name WORD inbound" "acl-in"
    "I" "" "packet-filter name WORD outbound" "acl-out"
    "I" "" "undo packet-filter <2000-3999> inbound" "acl-no-in"
    "I" "" "undo packet-filter <2000-3999> outbound" "acl-no-out"
    "I" "" "undo packet-filter name WORD inbound" "acl-no-in"
    "I" "" "undo packet-filter name WORD outbound" "acl-no-out"
    "U" "" "save force" "save"
    "S" "" "dhcp server ip-pool WORD" "sv-pool"
    "S" "" "undo dhcp server ip-pool WORD" "sv-no-pool"
    "S" "" "dhcp server forbidden-ip A.B.C.D" "sv-excl"
    "S" "" "dhcp server forbidden-ip A.B.C.D A.B.C.D" "sv-excl"
    "S" "" "undo dhcp server forbidden-ip A.B.C.D" "sv-no-excl"
    "S" "" "undo dhcp server forbidden-ip A.B.C.D A.B.C.D" "sv-no-excl"
    "D" "" "forbidden-ip A.B.C.D" "sv-skip"
    "D" "" "undo forbidden-ip A.B.C.D" "sv-no-skip"
    "D" "" "expired day <0-365>" "nothing"
    "D" "" "expired unlimited" "nothing"
    "I" "" "dhcp select server" "nothing"
    "I" "" "undo dhcp select" "sv-no-relays"
    "I" "" "dhcp relay server-address A.B.C.D" "sv-relay"
    "I" "" "undo dhcp relay server-address A.B.C.D" "sv-no-relay"
    "I" "rl" "nat outbound name WORD" "sv-out"
    "I" "rl" "undo nat outbound name WORD" "sv-no-out"
    "USIVRALDBXKTYZWM689" "" "display dhcp server ip-in-use" "sv-show-lease"
    "USIVRALDBXKTYZWM689" "" "display dhcp server pool" "sv-show-pool"
    "USIVRALDBXKTYZWM689" "rl" "display nat session" "sv-show-nat"
    "U" "" "reset dhcp server ip-in-use" "sv-clear-lease"
    "U" "rl" "reset nat session" "sv-clear-nat"
    "USIVRALDBXKTYZWM689" "" "display ip routing-table statistics" "later"
    "USIVRALDBXKTYZWM689" "sl" "display vlan brief" "d-vlan-brief"
    "USIVRALDBXKTYZWM689" "sl" "display vlan all" "d-vlan"
    "USIVRALDBXKTYZWM689" "sl" "display port trunk" "d-port"
    "SV" "sl" "vlan <1-4094> to <1-4094>" "vlan-to"
    "S" "sl" "undo vlan <1-4094> to <1-4094>" "no-vlan-to"
    "S" "sl" "stp global enable" "p-stp-on"
    "S" "sl" "undo stp global enable" "p-stp-off"
    "I" "" "speed auto" "no-speed"
    "I" "" "duplex auto" "no-duplex"
    "I" "r" "vlan-type dot1q vid <1-4094>" "dot1q"
    "I" "r" "undo vlan-type dot1q vid" "no-dot1q-all"
    "I" "l" "port link-mode bridge" "l2"
    "I" "l" "port link-mode route" "l3"
    "I" "sl" "undo port link-type" "p-access"
    "I" "sl" "port access vlan <1-4094>" "p-vlan"
    "I" "sl" "undo port access vlan" "no-p-vlan"
    "I" "sl" "port trunk permit vlan LINE" "t-allow"
    "I" "sl" "undo port trunk permit vlan LINE" "t-deny"
    "I" "sl" "port hybrid vlan LINE" "h-vlan"
    "I" "sl" "stp edged-port" "p-edge"
    "I" "rl" "ospf <1-65535> area <0-4294967295>" "p-if-area"
    "I" "rl" "ospf <1-65535> area A.B.C.D" "p-if-area"
    "I" "rl" "undo ospf <1-65535> area <0-4294967295>" "p-if-no-area"
    "I" "rl" "undo ospf <1-65535> area A.B.C.D" "p-if-no-area"
};
static NOT_COMWARE: &[&str] = &[
    "tunnel-protocol", "ike proposal", "ike peer", "ipsec proposal", "ipsec profile", "transform esp", "integrity-algorithm", "prf", "version <", "pre-shared-key cipher", "pre-shared-key simple", "ike-proposal", "remote-address", "ike-peer", "proposal WORD", "undo proposal",
    "lldp enable", "display lldp neighbor", "display lldp local", "ip ip-prefix", "display ip ip-prefix", "if-match acl", "if-match ip-prefix", "apply ip-address", "peer A.B.C.D ip-prefix", "peer WORD ip-prefix", "default ipv4-unicast", "synchronization", "summary automatic",
    "ipv4-family", "vrrp vrid <1-255> preempt-mode disable",
    "eth-trunk", "trunkport", "mode ", "display eth-trunk", "undo mode",
    "vlan batch", "stp enable", "stp disable", "negotiation", "dot1q termination", "arp broadcast", "portswitch", "port link-type access ", "port default", "port trunk allow-pass",
    "port hybrid tagged", "port hybrid untagged", "stp edged-port enable", "stp edged-port disable", "ospf enable", "port-group", "display port vlan", "traffic-filter",
    "ip pool", "dhcp select global", "dhcp relay server-ip", "excluded-ip-address", "lease", "display ip pool", "display nat session all", "reset ip pool", "reset nat session all",
];

pub fn available(kind: Kind, view: char, vendor: Vendor) -> Vec<&'static Cmd> {
    if vendor == Vendor::Comware {
        let mut t = crate::ios::table_of(CMDS, COMWARE, NOT_COMWARE, "undo ", kind, view);
        // The first of the two is the one of Huawei.
        if let Some(k) = t.iter().position(|c| c.pat == "undo port link-type" && c.id == "p-hybrid") {
            t.remove(k);
        }
        return crate::igp::more(t, kind, view, vendor);
    }
    let k = match kind {
        Kind::Router => 'r',
        Kind::Switch => 's',
        _ => 'l',
    };
    crate::igp::more(CMDS.iter().filter(|c| c.modes.contains(view) && (c.only.is_empty() || c.only.contains(k))).collect(), kind, view, vendor)
}

pub fn prompt(d: &Device, s: &Session) -> String {
    if s.banner.is_some() {
        return String::new();
    }
    let h = &d.hostname;
    match &s.at {
        At::User | At::Priv => format!("<{h}>"),
        At::Config | At::Kin(..) => format!("[{h}]"),
        At::If(v) if v.len() > 1 => format!("[{h}-port-group]"),
        At::If(v) => format!("[{h}-{}]", v[0]),
        At::Vlan(v) => format!("[{h}-vlan{}]", v[0]),
        At::Router(p) => format!("[{h}-ospf-{p}]"),
        At::Bgp(_) => format!("[{h}-bgp{}]", match (d.vendor, s.path.is_empty()) { (Vendor::Comware, true) => "-default", (Vendor::Comware, false) => "-default-ipv4", (_, true) => "", _ => "-af-ipv4" }),
        At::Ospf6(n) => format!("[{h}-ospfv3-{n}]"),
        At::Gate(..) => format!("[{h}]"),
        At::Vpn(c, n) => match (c, d.vendor) {
            ('K', _) => format!("[{h}-ike-proposal-{n}]"),
            ('T', Vendor::Huawei) => format!("[{h}-ipsec-proposal-{n}]"),
            ('T', _) => format!("[{h}-ipsec-transform-set-{n}]"),
            ('Y', _) => format!("[{h}-ipsec-profile-{n}]"),
            ('Z', Vendor::Huawei) => format!("[{h}-ike-peer-{n}]"),
            ('Z', _) => format!("[{h}-ike-profile-{n}]"),
            _ => format!("[{h}-ike-keychain-{n}]"),
        },
        At::Area(p, a) => format!("[{h}-ospf-{p}-area-{}]", crate::proto::area_text(*a)),
        At::Acl6(n) => format!("[{h}-acl{}-{n}]", if d.vendor == Vendor::Comware { "-ipv6-adv" } else { "6-adv" }),
        At::Acl(n) => format!("[{h}-acl-{}{}-{n}]", if d.vendor == Vendor::Comware { "ipv4-" } else { "" }, if d.acls.get(n).is_some_and(|a| a.basic) { "basic" } else { "adv" }),
        At::Map(n, _) => format!("[{h}-route-policy{}]", if d.vendor == Vendor::Comware { format!("-{n}-{}", if let At::Map(_, k) = &s.at { *k } else { 0 }) } else { String::new() }),
        At::Pool(n) => format!("[{h}-{}-{n}]", if d.vendor == Vendor::Comware { "dhcp-pool" } else { "ip-pool" }),
        At::Skip(p) => format!("[{h}-{p}]"),
        At::Igp(p, n) => format!("[{h}-{}-{n}{}]", p.name(), if s.path.is_empty() { "" } else { "-ipv4" }),
    }
}

/// `10 20 30 to 40`, as VRP writes lists of VLANs.
fn vlan_list(s: &str) -> Option<Vlans> {
    let mut out = Vlans::none();
    let w: Vec<&str> = s.split_whitespace().collect();
    let num = |x: &str| x.parse::<u16>().ok().filter(|n| (1..=4094).contains(n));
    let mut i = 0;
    while i < w.len() {
        let a = num(w[i])?;
        let b = if w.get(i + 1).is_some_and(|x| x.eq_ignore_ascii_case("to")) {
            i += 2;
            num(w.get(i)?)?
        } else {
            a
        };
        (a <= b).then_some(())?;
        (a..=b).for_each(|v| out.set(v, true));
        i += 1;
    }
    (!w.is_empty()).then_some(out)
}

pub fn vlan_text(v: &Vlans) -> String {
    let mut out: Vec<String> = vec![];
    for part in v.to_string().split(',') {
        match part.split_once('-') {
            Some((a, b)) => out.push(format!("{a} to {b}")),
            None => out.push(part.into()),
        }
    }
    out.join(" ")
}

/// `GE0/0/1` in tables.
fn ge(name: &str) -> String {
    name.replacen("Vlan-interface", "Vlan", 1).replacen("Ten-GigabitEthernet", "XGE", 1).replacen("XGigabitEthernet", "XGE", 1).replacen("GigabitEthernet", "GE", 1).replacen("Ethernet", "Eth", 1)
}

fn vlan_desc(v: u16, name: &str) -> String {
    if name == vlan_name(v) { format!("VLAN {v:04}") } else { name.into() }
}

fn ms(us: u64) -> u64 {
    us.div_ceil(1000)
}

pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let hp = d.vendor == Vendor::Comware;
    let f = &d.ifaces[i];
    let mode = f.tunnel.as_ref().filter(|_| hp).map(|t| if t.gre == Some(false) { " mode ipsec" } else { " mode gre" }).unwrap_or("");
    let mut t = vec![format!("interface {}{mode}", f.name)];
    let mut p = |s: String| t.push(format!(" {s}"));
    if !f.desc.is_empty() {
        p(format!("description {}", f.desc));
    }
    crate::meet::iface_config(d, f).into_iter().for_each(&mut p);
    if f.shutdown {
        p("shutdown".into());
    }
    if (f.speed != "auto" || f.duplex != "auto") && !hp {
        p("undo negotiation auto".into());
    }
    if f.speed != "auto" {
        p(format!("speed {}", f.speed));
    }
    if f.duplex != "auto" {
        p(format!("duplex {}", f.duplex));
    }
    if let Some((v, _)) = f.tag {
        p(if hp { format!("vlan-type dot1q vid {v}") } else { format!("dot1q termination vid {v}") });
    }
    let member = f.kind == PortKind::Physical && f.bundle.is_some();
    if f.kind != PortKind::Physical {
        crate::lag::iface_config(d, i).into_iter().for_each(&mut p);
    }
    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && d.kind.switches() && !(member && !hp) && !f.name.starts_with("Route") {
        let none = Vlans::none();
        let mut one = Vlans::none();
        one.set(1, true);
        match f.mode {
            Mode::Routed => p(if hp { "port link-mode route" } else { "undo portswitch" }.into()),
            Mode::Access => {
                if !hp {
                    p("port link-type access".into());
                }
                if f.access != 1 {
                    p(format!("port {} vlan {}", if hp { "access" } else { "default" }, f.access));
                }
            }
            Mode::Trunk => {
                p("port link-type trunk".into());
                if f.native != 1 {
                    p(format!("port trunk pvid vlan {}", f.native));
                }
                if !f.allowed.has(1) {
                    p(format!("undo port trunk {} vlan 1", if hp { "permit" } else { "allow-pass" }));
                }
                let mut rest = f.allowed.clone();
                rest.set(1, false);
                if rest != none {
                    p(format!("port trunk {} vlan {}", if hp { "permit" } else { "allow-pass" }, vlan_text(&rest)));
                }
            }
            _ => {
                if hp {
                    p("port link-type hybrid".into());
                }
                if f.native != 1 {
                    p(format!("port hybrid pvid vlan {}", f.native));
                }
                if !f.untagged.has(1) {
                    p("undo port hybrid vlan 1".into());
                }
                if f.allowed != none {
                    let v = vlan_text(&f.allowed);
                    p(if hp { format!("port hybrid vlan {v} tagged") } else { format!("port hybrid tagged vlan {v}") });
                }
                let mut rest = f.untagged.clone();
                rest.set(1, false);
                if f.untagged != one && rest != none {
                    let v = vlan_text(&rest);
                    p(if hp { format!("port hybrid vlan {v} untagged") } else { format!("port hybrid untagged vlan {v}") });
                }
            }
        }
    }
    for (k, n) in f.ips.iter().enumerate() {
        p(format!("ip address {} {}{}", n.ip, n.mask(), if k > 0 { " sub" } else { "" }));
    }
    crate::six::iface_config(d, i).into_iter().for_each(&mut p);
    crate::tunnel::iface_config(d, i).into_iter().for_each(&mut p);
    crate::gate::config(d, i).into_iter().for_each(&mut p);
    crate::acl::vrp_iface(d, i).into_iter().for_each(&mut p);
    crate::fence::iface(d, i).into_iter().for_each(&mut p);
    crate::services::iface_config(d, i).into_iter().for_each(&mut p);
    crate::proto_cli::vrp_iface(d, i).into_iter().for_each(&mut p);
    crate::igp::vrp_iface(d, i).into_iter().for_each(&mut p);
    if f.tag.is_some() && !hp {
        p("arp broadcast enable".into());
    }
    if f.kind == PortKind::Physical {
        crate::lag::iface_config(d, i).into_iter().for_each(&mut p);
    }
    t.push("#".into());
    t
}

pub fn config(d: &Device, compact: bool) -> Vec<String> {
    let mut t = vec!["#".to_string(), format!("sysname {}", d.hostname), "#".into()];
    t.extend(crate::kept::config(d));
    let mut all = Vlans::none();
    d.vlans.keys().filter(|v| **v != 1).for_each(|v| all.set(*v, true));
    let hp = d.vendor == Vendor::Comware;
    if hp {
        for (v, name) in d.vlans.iter().filter(|(v, _)| **v != 1) {
            t.push(format!("vlan {v}"));
            if *name != vlan_name(*v) {
                t.push(format!(" name {name}"));
            }
            t.push("#".into());
        }
    } else if all != Vlans::none() {
        // Long lists are split, as on the device: ten entries a line.
        for part in vlan_text(&all).replace(" to ", "~").split(' ').collect::<Vec<_>>().chunks(10) {
            t.push(format!("vlan batch {}", part.join(" ").replace('~', " to ")));
        }
        t.push("#".into());
    }
    t.extend(crate::proto_cli::vrp_stp_config(d));
    if !d.banner.is_empty() {
        t.extend(format!("header shell information \"{}\"", d.banner).split('\n').map(String::from));
        t.push("#".into());
    }
    for (v, name) in d.vlans.iter().filter(|(v, n)| **n != vlan_name(**v) && (!hp || **v == 1)) {
        t.extend([format!("vlan {v}"), format!(" description {name}"), "#".into()]);
    }
    t.extend(crate::meet::config(d));
    t.extend(crate::acl::vrp_config(d));
    t.extend(crate::fence::config(d));
    t.extend(crate::services::pools_config(d));
    t.extend(crate::six::config(d));
    t.extend(crate::tunnel::config(d));
    for i in d.ordered() {
        let lines = iface_config(d, i);
        let plain = matches!(d.ifaces[i].kind, PortKind::Physical | PortKind::Svi(1)) && lines.len() == 2;
        if !compact || !plain {
            t.extend(lines);
        }
    }
    if !compact {
        t.extend(["interface NULL0".into(), "#".into()]);
    }
    t.extend(crate::bgp::config(d));
    t.extend(crate::rules::config(d));
    t.extend(crate::proto_cli::vrp_ospf_config(d));
    t.extend(crate::igp::vrp_config(d));
    for r in &d.routes {
        let mut l = format!("ip route-static {} {}", r.net.ip, r.net.mask());
        if let Some(o) = &r.out {
            l += &format!(" {o}");
        }
        if let Some(v) = r.via {
            l += &format!(" {v}");
        }
        if r.distance != 60 {
            l += &format!(" preference {}", r.distance);
        }
        if !r.name.is_empty() && r.out.is_none() {
            l += &format!(" description {}", r.name);
        }
        t.push(l);
    }
    if !d.routes.is_empty() {
        t.push("#".into());
    }
    t.extend(crate::six::routes_config(d));
    if !d.routes6.is_empty() {
        t.push("#".into());
    }
    t.push("return".into());
    t
}

impl Lab {
    pub fn vrp_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        if let Some((end, mut text)) = s.banner.take() {
            match line.split_once(end) {
                Some((last, _)) => {
                    text.push_str(last);
                    self.devices[d].banner = text;
                }
                None => {
                    text.push_str(line);
                    text.push('\n');
                    s.banner = Some((end, text));
                }
            }
            return ok("");
        }
        let body = line.trim_end();
        let bare = body.trim_start();
        if bare.is_empty() || bare.starts_with('#') {
            return ok("");
        }
        s.history.push(bare.into());
        if s.history.len() > 200 {
            s.history.remove(0);
        }
        let (cmd, pipe) = if "display".starts_with(&bare.split(' ').next().unwrap_or("").to_lowercase()) { split_pipe_any(body) } else { split_pipe(body) };
        let mut r = self.vrp_line(d, s, cmd);
        if let (Some(how), None) = (pipe, r.error) {
            match filter(&r.out, how) {
                Ok(t) => r.out = t,
                Err(()) => return self.vrp_wrong(d, s, body.find('|').unwrap_or(0) + 1, "Unrecognized command"),
            }
        }
        r
    }

    fn vrp_wrong(&self, d: usize, s: &Session, at: usize, what: &str) -> Reply {
        let pad = " ".repeat(prompt(&self.devices[d], s).chars().count() + at);
        let kind = match what {
            "Incomplete command" => "incomplete",
            "Ambiguous command" => "ambiguous",
            _ => "invalid",
        };
        err(kind, format!("{pad}^\nError: {what} found at '^' position."))
    }

    fn vrp_line(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        let dev = self.devices[d].clone();
        let name = |x: &str| dev.iface_name(x);
        let table = |view| Table { cmds: available(dev.kind, view, dev.vendor), iface: &name, types: dev.iface_types() };
        let view = letter(&s.at);
        let mut m = table(view).find(line);
        if !matches!(m, Match::Ok(..)) && matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Vpn(..) | At::Area(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..)) {
            let up = table('R').find(line);
            if let (At::Area(p, _), Match::Ok(..)) = (&s.at, &up) {
                s.at = At::Router(*p);
                m = up;
            }
        }
        if !matches!(m, Match::Ok(..)) && matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Vpn(..) | At::Area(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..)) {
            let system = table('S').find(line);
            if matches!(system, Match::Ok(..)) {
                s.at = At::Config;
                m = system;
            }
        }
        if let Match::Ok(id, args) = m {
            if let (At::Skip(_), false) = (&s.at, matches!(id, "quit" | "return" | "ping" | "tracert") || id.starts_with("d-")) {
                s.at = At::Config;
            }
            return self.vrp_run(d, s, id, &args);
        }
        if let Some(r) = self.keep(d, s, line) {
            return r;
        }
        let low = line.trim_start().to_lowercase();
        let known = low.strip_prefix("undo ").unwrap_or(&low).trim_start();
        let words: Vec<&str> = known.split_whitespace().collect();
        let undo = low.starts_with("undo ");
        if view != 'U' && !undo {
            let opens = |w: &str| {
                let want: Vec<&str> = w.split(' ').collect();
                words.len() >= want.len() && want.iter().zip(&words).all(|(w, t)| w == t || (t.len() >= 3 && w.starts_with(t)))
            };
            if let Some((_, p)) = SECTIONS.iter().find(|(w, _)| opens(w)) {
                s.at = At::Skip(p);
                return err("unsupported", NOT_YET);
            }
        }
        if let At::Skip(_) = s.at {
            return err("unsupported", NOT_YET);
        }
        let end = line.trim_end().len();
        match m {
            Match::Incomplete => return self.vrp_wrong(d, s, end + 1, "Incomplete command"),
            Match::Ambiguous => return self.vrp_wrong(d, s, line.len() - line.trim_start().len(), "Ambiguous command"),
            _ => {}
        }
        let Match::Invalid(at) = m else { return ok("") };
        let first = words.first().copied().unwrap_or("");
        let second = words.get(1).copied().unwrap_or("");
        let place = line[..at].split_whitespace().count() - usize::from(undo && at > 0);
        let display = first.len() >= 3 && "display".starts_with(first);
        // Right on a real device up to where our tables end: say "not yet", not "wrong".
        let later = if display {
            (1..=2).contains(&place) && starts(DISPLAY_LATER, second) && !(place == 2 && words.len() == 3 && ["routing-table", "interface"].contains(&second))
        } else if view == 'B' && first.len() >= 2 && "peer".starts_with(first) && place == 2 {
            words.get(2).is_some_and(|w| w.len() >= 3 && starts(PEER_LATER, w))
        } else {
            place <= 1 && LATER.iter().any(|(v, w)| (v.contains(view) || view != 'U' && *v == "S") && starts(w, first))
        };
        if dev.kind == Kind::Switch && place == 0 && !undo && view != 'U' && ["bgp", "ospf", "rip", "isis"].contains(&first) {
            return err("rejected", "Error: netzy: this is a layer 2 switch, it does not route. A router or a layer 3 switch does.");
        }
        if later {
            return err("unsupported", NOT_YET);
        }
        // A wrong value where a value belongs, a wrong word elsewhere.
        let next = table(view).next(&line[..at]).or_else(|_| table('S').next(&line[..at])).unwrap_or_default();
        let value = next.iter().any(|w| w.starts_with('<') && w != "<cr>" || ["A.B.C.D", "MASK", "LINE", "WORD"].contains(&w.as_str()) || dev.iface_types().contains(w));
        self.vrp_wrong(d, s, at, if value && place > 0 { "Wrong parameter" } else { "Unrecognized command" })
    }

    pub fn vrp_help(&self, d: usize, s: &Session, line: &str) -> String {
        let dev = &self.devices[d];
        let table = Table { cmds: available(dev.kind, letter(&s.at), dev.vendor), iface: &|x: &str| dev.iface_name(x), types: dev.iface_types() };
        match table.next(line) {
            Ok(w) if w.is_empty() => "Error: Unrecognized command found at '^' position.".into(),
            Ok(w) => {
                let wide = w.iter().map(|x| x.len()).max().unwrap_or(0).max(12);
                w.iter().map(|x| format!("  {x:wide$}  {}", help_text(line, x)).trim_end().to_string()).collect::<Vec<_>>().join("\n")
            }
            Err(Match::Ambiguous) => "Error: Ambiguous command found at '^' position.".into(),
            Err(_) => "Error: Unrecognized command found at '^' position.".into(),
        }
    }

    pub fn vrp_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        let dev = &self.devices[d];
        let name = |x: &str| dev.iface_name(x);
        let go = |view| Table { cmds: available(dev.kind, view, dev.vendor), iface: &name, types: dev.iface_types() }.complete(line);
        go(letter(&s.at)).or_else(|| matches!(s.at, At::If(_) | At::Vlan(_) | At::Router(_) | At::Bgp(_) | At::Ospf6(_) | At::Vpn(..) | At::Area(..) | At::Acl(_) | At::Acl6(_) | At::Pool(_) | At::Map(..)).then(|| go('S')).flatten())
    }

    fn vrp_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let num = |i: usize| a[i].parse::<u16>().unwrap_or(0);
        match id {
            // Comware: vlan 10 to 20, and the kind of tag behind the list.
            "vlan-to" | "no-vlan-to" => return self.vrp_run(d, s, if id == "vlan-to" { "batch" } else { "no-batch" }, &[format!("{} to {}", a[0], a[1])]),
            "h-vlan" => {
                let (list, how) = a[0].trim().rsplit_once(' ').unwrap_or((&a[0], ""));
                let id = match how {
                    "tagged" => "h-tag",
                    "untagged" => "h-untag",
                    _ => return rejected("Wrong parameter: the list ends with tagged or untagged."),
                };
                return self.vrp_run(d, s, id, &[list.to_string()]);
            }
            "system" => {
                s.at = At::Config;
                return ok("Enter system view, return user view with Ctrl+Z.");
            }
            "quit" => {
                s.at = match s.at.clone() {
                    At::User | At::Priv => return Reply { closed: true, ..Default::default() },
                    At::Config => At::User,
                    At::Area(p, _) => At::Router(p),
                    At::Igp(p, n) if !s.path.is_empty() => {
                        s.path.clear();
                        At::Igp(p, n)
                    }
                    At::Bgp(n) if !s.path.is_empty() => {
                        s.path.clear();
                        At::Bgp(n)
                    }
                    _ => At::Config,
                }
            }
            "return" => s.at = At::User,
            "nothing" => {}
            "save" => {
                self.devices[d].startup = Some(config(&self.devices[d], true));
                return ok("The current configuration will be written to the device.\nInfo: The current configuration was saved to the device successfully.");
            }
            "erase" => {
                self.devices[d].startup = None;
                return ok("Info: Now clearing the configuration in the device.\nInfo: Succeeded in clearing the configuration in the device.");
            }
            "reboot" => {
                self.reload(d);
                *s = Session::default();
                return ok("Info: system is rebooting, please wait...");
            }
            "reset-arp" => self.devices[d].arp.clear(),
            "reset-mac" => self.devices[d].macs.clear(),
            "reset-count" => self.devices[d].ifaces.iter_mut().for_each(|f| f.count = Counters::default()),
            "ping" => return self.vrp_ping(d, &a[0]),
            "tracert" => return self.vrp_tracert(d, &a[0]),
            "d-hist" => return ok(s.history.iter().rev().take(10).rev().map(|h| format!("  {h}")).collect::<Vec<_>>().join("\n")),
            "d-this" => {
                let dev = &self.devices[d];
                let t: Vec<String> = match &s.at {
                    At::If(v) => v.iter().filter_map(|n| dev.iface(n)).flat_map(|i| iface_config(dev, i)).collect(),
                    At::Vlan(v) => {
                        let n = &dev.vlans[&v[0]];
                        let mut t = vec![format!("vlan {}", v[0])];
                        if *n != vlan_name(v[0]) {
                            t.push(format!(" description {n}"));
                        }
                        t.push("#".into());
                        t
                    }
                    At::Router(_) | At::Area(..) => crate::proto_cli::vrp_ospf_config(dev),
                    At::Bgp(_) => crate::bgp::config(dev),
                    At::Igp(p, _) => crate::igp::vrp_config(dev).into_iter().skip_while(|l| !l.starts_with(p.name())).take_while(|l| l.starts_with(p.name()) || l.starts_with(' ')).chain(["#".to_string()]).collect(),
                    At::Map(n, _) => crate::rules::config(dev).into_iter().skip_while(|l| !l.starts_with(&format!("route-policy {n} "))).take_while(|l| !l.starts_with("route-policy ") || l.starts_with(&format!("route-policy {n} "))).collect(),
                    At::Ospf6(_) => crate::six::config(dev).into_iter().skip_while(|l| !l.starts_with("ospfv3")).collect(),
                    _ => vec![format!("sysname {}", dev.hostname), "#".into()],
                };
                return ok(format!("#\n{}\nreturn", t.join("\n")));
            }
            "vr-no-preempt" if self.devices[d].vendor == Vendor::Huawei && s.history.last().is_some_and(|l| l.trim_start().starts_with("un")) => return self.gate_run(d, s, "vr-preempt", a),
            _ if id.starts_with("lg-") => return self.lag_run(d, s, id, a),
            _ if id.starts_with("ld-") => return self.lag_show(d, id),
            _ if id.starts_with("dr-") => return self.door_run(d, s, id, a),
            _ if id.starts_with("ig-") => return self.igp_run(d, s, id, a),
            _ if id.starts_with("gs-") => return self.igp_show(d, id),
            _ if id.starts_with("bg-") => return self.bgp_run(d, s, id, a),
            _ if id.starts_with("db-") => return self.bgp_show(d, id, a),
            _ if id.starts_with("ru-") => return self.rules_run(d, s, id, a),
            _ if id.starts_with("rs-") => return self.rules_show(d, id, a),
            _ if id.starts_with("ll-") => return self.meet_run(d, s, id),
            _ if id.starts_with("ls-") => return self.meet_show(d, id, a),
            "s6-trace" => return self.trace_six(d, a[0].parse().unwrap()),
            "s6-clear" => self.devices[d].near6.clear(),
            _ if id.starts_with("s6-") => return self.six_show(d, id, a),
            _ if id.starts_with("v6") => return self.six_run(d, s, id, a),
            _ if id.starts_with("vs-") => return self.vpn_show(d, id),
            _ if ["tn-", "tm-", "vp-", "vk-", "vt-", "vy-", "vz-", "vw-"].iter().any(|x| id.starts_with(x)) => return self.vpn_run(d, s, id, a),
            _ if id.starts_with("vr-") => return self.gate_run(d, s, id, a),
            _ if id.starts_with("dv-") => return self.gate_show(d, id),
            _ if id.starts_with("sv-") => return self.service_run(d, s, id, a),
            _ if id.starts_with("acl-") => return self.acl_run(d, s, id, a),
            _ if id.starts_with("fe-") => return self.fence_run(d, s, id, a),
            _ if id.starts_with("p-") && !matches!(id, "p-access" | "p-trunk" | "p-hybrid" | "p-vlan") => return self.proto_run(d, s, id, a),
            _ if id.starts_with("d-stp") || id.starts_with("d-ospf") => return self.vrp_proto_display(d, id),
            _ if id.starts_with("d-") => return self.vrp_display(d, id, a),

            // ---- system view ----
            "name" => {
                if a[0].len() > 246 {
                    return rejected("The length of the host name is out of range.");
                }
                self.devices[d].hostname = a[0].clone();
            }
            "no-name" => self.devices[d].hostname = "Huawei".into(),
            "header" => {
                // "text", %text%, or the first character at both ends; it may run over several lines.
                let mut c = a[0].chars();
                let end = c.next().unwrap_or('"');
                match c.as_str().split_once(end) {
                    Some((t, _)) => self.devices[d].banner = t.into(),
                    None => s.banner = Some((end, format!("{}\n", c.as_str()))),
                }
            }
            "no-header" => self.devices[d].banner.clear(),
            "int" => {
                if a[0] == "NULL0" {
                    return ok("");
                }
                let dev = &mut self.devices[d];
                if let Some(v) = a[0].starts_with("Vlan").then(|| a[0].trim_start_matches(|c: char| !c.is_ascii_digit())) {
                    if !dev.vlans.contains_key(&v.parse().unwrap_or(0)) {
                        return rejected("Can not create this interface because the interface number is invalid: create the VLAN first.");
                    }
                }
                dev.ensure_iface(&a[0]);
                s.at = At::If(vec![a[0].clone()]);
            }
            "group" => {
                let dev = &self.devices[d];
                // g0/0/1 to g0/0/8 g0/0/12
                let spaced = a[0].replace(" to ", "~").replace(" TO ", "~");
                let mut list: Vec<String> = vec![];
                for part in join_types(&spaced) {
                    let (x, y) = part.split_once('~').unwrap_or((&part, &part));
                    let ends = dev.iface_name(x).zip(dev.iface_name(y)).and_then(|(x, y)| dev.iface(&x).zip(dev.iface(&y)));
                    match ends {
                        Some((x, y)) if x <= y && y < dev.ports => list.extend((x..=y).map(|i| dev.ifaces[i].name.clone())),
                        _ => return rejected("Wrong parameter: name ports of this device, for example g0/0/1 to g0/0/4."),
                    }
                }
                if list.len() == 1 {
                    list.push(list[0].clone());
                }
                s.at = At::If(list);
            }
            "no-int" => {
                let dev = &mut self.devices[d];
                match dev.iface(&a[0]) {
                    None => return rejected("The interface does not exist."),
                    Some(i) if dev.ifaces[i].kind == PortKind::Physical => return rejected("The physical interface cannot be deleted."),
                    Some(i) => dev.drop_iface(i),
                }
            }
            "vlan" => {
                self.devices[d].vlans.entry(num(0)).or_insert(vlan_name(num(0)));
                s.at = At::Vlan(vec![num(0)]);
            }
            "batch" => {
                let Some(v) = vlan_list(&a[0]) else { return rejected("Wrong parameter: VLANs are written 10 20 30 to 40.") };
                for n in v.iter() {
                    self.devices[d].vlans.entry(n).or_insert(vlan_name(n));
                }
                return ok("Info: This operation may take a few seconds. Please wait for a moment...done.");
            }
            "no-vlan" | "no-batch" => {
                let Some(v) = vlan_list(&a[0]) else { return rejected("Wrong parameter: VLANs are written 10 20 30 to 40.") };
                let dev = &mut self.devices[d];
                if v.has(1) {
                    return rejected("The default VLAN cannot be deleted.");
                }
                if v.iter().any(|n| dev.svi(n).is_some()) {
                    return rejected("The VLAN has a L3 interface. Please delete it first.");
                }
                for n in v.iter() {
                    dev.vlans.remove(&n);
                    dev.macs.retain(|k, _| k.0 != n);
                }
            }
            _ if id.starts_with("route-") => return self.vrp_route(d, id, a),
            _ if id.starts_with("no-route") => {
                let net = Net::new(a[0].parse().unwrap_or(Ip::UNSPECIFIED), mask_len(&a[1]));
                let dev = &mut self.devices[d];
                let n = dev.routes.len();
                dev.routes.retain(|r| {
                    !(r.net == Net::new(net.network(), net.len)
                        && match id {
                            "no-route" => true,
                            "no-route-via" => r.via.map(|v| v.to_string()).as_deref() == Some(&a[2]),
                            _ => r.out.as_deref() == Some(&a[2]),
                        })
                });
                if n == dev.routes.len() {
                    return rejected("The specified route does not exist.");
                }
            }

            // ---- VLAN view ----
            "v-desc" | "v-no-desc" => {
                if let At::Vlan(v) = &s.at {
                    self.devices[d].vlans.insert(v[0], a.first().cloned().unwrap_or(vlan_name(v[0])));
                }
            }
            "v-port" => {
                let At::Vlan(v) = s.at.clone() else { return ok("") };
                let mut inner = Session { at: At::Config, ..Default::default() };
                let r = self.vrp_run(d, &mut inner, "group", a);
                let At::If(ports) = inner.at else { return r };
                for n in ports {
                    let i = self.devices[d].iface(&n).unwrap_or(0);
                    let f = &mut self.devices[d].ifaces[i];
                    if f.mode != Mode::Access {
                        return rejected("The port is not an access port: port link-type access.");
                    }
                    f.access = v[0];
                }
            }

            // ---- interface view ----
            _ => {
                let At::If(names) = s.at.clone() else { return ok("") };
                let mut out = Reply::default();
                for n in names {
                    if let Some(i) = self.devices[d].iface(&n) {
                        let r = self.vrp_iface(d, i, id, a);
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

    fn vrp_route(&mut self, d: usize, id: &str, a: &[String]) -> Reply {
        let net = Net::new(a[0].parse().unwrap_or(Ip::UNSPECIFIED), mask_len(&a[1]));
        // VRP cuts host bits off by itself.
        let net = Net::new(net.network(), net.len);
        let dev = &mut self.devices[d];
        let (out, via, rest) = match id {
            _ if id.starts_with("route-via") => (None, a[2].parse::<Ip>().ok(), &a[3..]),
            _ if id.starts_with("route-full") => (Some(a[2].clone()), a[3].parse().ok(), &a[4..]),
            _ => (Some(a[2].clone()), None, &a[3..]),
        };
        if via.is_some_and(|v| !usable(v) || dev.ifaces.iter().any(|f| f.ips.iter().any(|n| n.ip == v))) {
            return rejected("The next hop address is invalid.");
        }
        if let (Some(o), None) = (&out, via) {
            // On Ethernet VRP wants to know whom to ask.
            if dev.iface(o).is_some_and(|i| dev.ifaces[i].kind != PortKind::Loopback) {
                return rejected("The outbound interface is a broadcast interface: a next hop address must be specified.");
            }
        }
        let distance = if id.ends_with("pref") || id.ends_with("both") { rest[0].parse().unwrap_or(60) } else { 60 };
        let name = if id.ends_with("desc") || id.ends_with("both") { rest.last().cloned().unwrap_or_default() } else { String::new() };
        dev.routes.retain(|r| !(r.net == net && r.via == via && r.out == out));
        dev.routes.push(Static { net, via, out, distance, name });
        ok("")
    }

    fn vrp_iface(&mut self, d: usize, i: usize, id: &str, a: &[String]) -> Reply {
        let num = |i: usize| a[i].parse::<u16>().unwrap_or(0);
        let port = self.devices[d].is_switchport(i);
        let physical = self.devices[d].ifaces[i].kind == PortKind::Physical;
        let l2 = id.starts_with("p-") || id.starts_with("no-p-") || id.starts_with("t-") || id.starts_with("no-t-") || id.starts_with("h-") || id.starts_with("no-h-");
        if l2 && !port {
            return rejected("The interface is not a layer 2 port.");
        }
        let dev = &mut self.devices[d];
        if id == "addr" || id == "addr-sub" {
            if port {
                return rejected("A layer 2 port has no IP address. Give it to an interface Vlanif.");
            }
            if matches!(dev.ifaces[i].kind, PortKind::Sub { .. }) && dev.ifaces[i].tag.is_none() {
                return rejected("Set the VLAN of the subinterface first: dot1q termination vid.");
            }
            let n = Net::new(a[0].parse().unwrap_or(Ip::UNSPECIFIED), mask_len(&a[1]));
            if !n.is_host() || n.len == 0 {
                return rejected("The specified IP address is invalid.");
            }
            for (o, f) in dev.ifaces.iter().enumerate() {
                for (k, x) in f.ips.iter().enumerate() {
                    let replaced = o == i && k == 0 && id == "addr";
                    if !replaced && x.overlaps(n) && !(o == i && x.network() == n.network() && x.len == n.len && x.ip != n.ip) {
                        return rejected(&format!("The specified address conflicts with another address ({}).", f.name));
                    }
                }
            }
            let ips = &mut dev.ifaces[i].ips;
            match (id, ips.is_empty()) {
                ("addr", false) => ips[0] = n,
                ("addr", true) => ips.push(n),
                (_, true) => return rejected("Please configure the primary address first."),
                _ => ips.push(n),
            }
            dev.arp.retain(|_, l| l.iface != i);
            return ok("");
        }
        let list = || vlan_list(&a[0]);
        let all = || if a[0].eq_ignore_ascii_case("all") { Some(Vlans::all()) } else { vlan_list(&a[0]) };
        let bad_list = || rejected("Wrong parameter: VLANs are written 10 20 30 to 40.");
        let wrong_type = || rejected("Please renew the default configurations: the link type of the port does not fit.");
        let taken = dev.ifaces.iter().enumerate().any(|(o, f)| {
            let same = matches!((f.kind, dev.ifaces[i].kind), (PortKind::Sub { parent: x }, PortKind::Sub { parent: y }) if x == y);
            id == "dot1q" && o != i && same && f.tag.is_some_and(|t| t.0 == num(0))
        });
        let exists = id != "p-vlan" || dev.vlans.contains_key(&num(0));
        let f = &mut dev.ifaces[i];
        match id {
            "desc" => f.desc = a[0].clone(),
            "no-desc" => f.desc.clear(),
            "shut" => f.shutdown = true,
            "no-shut" => f.shutdown = false,
            "no-addr" => {
                f.ips.clear();
                dev.arp.retain(|_, l| l.iface != i);
            }
            "no-addr-one" | "no-addr-sub" => {
                let at = f.ips.iter().position(|n| n.ip.to_string() == a[0]);
                match at {
                    Some(0) if f.ips.len() > 1 => return rejected("Please delete the sub address first."),
                    Some(k) => {
                        f.ips.remove(k);
                    }
                    None => return rejected("The address does not exist."),
                }
                dev.arp.retain(|_, l| l.iface != i);
            }
            "auto" => {
                f.speed = "auto".into();
                f.duplex = "auto".into();
            }
            "speed" if !matches!(num(0), 10 | 100 | 1000) => return rejected("The speed is 10, 100 or 1000."),
            "speed" => f.speed = a[0].clone(),
            "no-speed" => f.speed = "auto".into(),
            "full" | "half" => f.duplex = id.into(),
            "no-duplex" => f.duplex = "auto".into(),
            "dot1q" if physical => return rejected("This belongs on a subinterface, for example interface g0/0/0.10."),
            "dot1q" if taken => return rejected("The VLAN is already used by another subinterface of this port."),
            "dot1q" => f.tag = Some((num(0), false)),
            "no-dot1q" | "no-dot1q-all" => {
                f.tag = None;
                f.ips.clear();
            }
            "l2" if physical && f.mode == Mode::Routed => {
                f.ips.clear();
                hybrid(f);
            }
            "l3" if physical => {
                f.mode = Mode::Routed;
                dev.macs.retain(|_, m| m.iface != i);
            }
            "l2" | "l3" => return rejected("This is not a physical port."),
            "p-access" => {
                if f.mode != Mode::Access {
                    f.mode = Mode::Access;
                    f.access = 1;
                }
            }
            "p-trunk" => {
                if f.mode != Mode::Trunk {
                    f.mode = Mode::Trunk;
                    f.native = 1;
                    // Unlike Cisco: only VLAN 1 passes until allow-pass names more.
                    f.allowed = Vlans::none();
                    f.allowed.set(1, true);
                }
            }
            "p-hybrid" => {
                if f.mode != Mode::Hybrid {
                    hybrid(f);
                }
            }
            "p-vlan" if f.mode != Mode::Access => return wrong_type(),
            "p-vlan" if !exists => return rejected("The VLAN does not exist."),
            "p-vlan" => f.access = num(0),
            "no-p-vlan" => f.access = 1,
            _ if (id.starts_with("t-") || id.starts_with("no-t-")) && f.mode != Mode::Trunk => return wrong_type(),
            _ if (id.starts_with("h-") || id.starts_with("no-h-")) && f.mode != Mode::Hybrid => return wrong_type(),
            "t-allow" | "t-deny" => {
                let Some(v) = all() else { return bad_list() };
                v.iter().for_each(|n| f.allowed.set(n, id == "t-allow"));
            }
            "t-pvid" | "h-pvid" => f.native = num(0),
            "no-t-pvid" | "no-h-pvid" => f.native = 1,
            "h-tag" | "h-untag" | "h-none" => {
                let Some(v) = list() else { return bad_list() };
                for n in v.iter() {
                    f.allowed.set(n, id == "h-tag");
                    f.untagged.set(n, id == "h-untag");
                }
            }
            _ => return err("unsupported", NOT_YET),
        }
        ok("")
    }

    fn vrp_ping(&mut self, d: usize, line: &str) -> Reply {
        let mut spec = ProbeSpec { size: 84, ..ProbeSpec::to(Ip::UNSPECIFIED) };
        let (mut count, mut dst) = (5u16, None);
        let usage = || rejected("ping takes: [-c 1-1000] [-s 20-1472] [-a source address] [-t timeout in ms] address");
        // ping ipv6 2001:db8::1, and Comware's way without the word.
        let words: Vec<&str> = line.split_whitespace().filter(|w| *w != "ipv6").collect();
        if let Some(to) = words.last().and_then(|x| x.parse::<crate::six::Ip6>().ok()) {
            let after = |k: &str| words.iter().position(|w| *w == k).and_then(|i| words.get(i + 1)?.parse::<u16>().ok());
            return self.ping_six(d, to, after("-c").unwrap_or(5).clamp(1, 1000), after("-s").unwrap_or(56).clamp(20, 1452) + 48);
        }
        let mut w = line.split_whitespace();
        while let Some(k) = w.next() {
            if !k.starts_with('-') {
                match k.parse::<Ip>() {
                    Ok(ip) if dst.is_none() => dst = Some(ip),
                    _ => return rejected(&format!("Unknown host {k}. netzy has no DNS yet: use an IP address.")),
                }
                continue;
            }
            let v = w.next().unwrap_or("");
            let n = v.parse::<u32>().unwrap_or(0);
            match k {
                "-c" if (1..=1000).contains(&n) => count = n as u16,
                "-s" if (20..=1472).contains(&n) => spec.size = n as u16 + 28,
                "-t" if n <= 65_535 && n > 0 => spec.timeout = n as u64 * 1000,
                "-a" => match v.parse::<Ip>().ok().filter(|ip| self.owns(d, *ip).is_some()) {
                    Some(ip) => spec.src = Some(ip),
                    None => return rejected("The source address is not a working address of this device."),
                },
                _ => return usage(),
            }
        }
        let Some(dst) = dst else { return usage() };
        spec.dst = dst;
        let probes = self.ping(d, spec, count);
        let bytes = spec.size - 28;
        let mut t = format!("  PING {dst}: {bytes}  data bytes, press CTRL_C to break");
        for p in &probes {
            t += &match (p.answer, p.from) {
                (Answer::Reply, Some(f)) => format!("\n    Reply from {f}: bytes={bytes} Sequence={} ttl={} time={} ms", p.seq, p.ttl, ms(p.us)),
                (Answer::Unreachable(_), Some(f)) => format!("\n    Destination host unreachable, reported by {f}"),
                (Answer::Exceeded, Some(f)) => format!("\n    TTL expired in transit, reported by {f}"),
                _ => "\n    Request time out".into(),
            };
        }
        let good: Vec<u64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| ms(p.us)).collect();
        t += &format!(
            "\n\n  --- {dst} ping statistics ---\n    {count} packet(s) transmitted\n    {} packet(s) received\n    {:.2}% packet loss",
            good.len(),
            (count as usize - good.len()) as f64 * 100.0 / count as f64
        );
        if let (Some(a), Some(b)) = (good.iter().min(), good.iter().max()) {
            t += &format!("\n    round-trip min/avg/max = {a}/{}/{b} ms", good.iter().sum::<u64>() / good.len() as u64);
        }
        if self.sim.storm {
            t += "\nWarning: netzy: the switches form a loop and spanning tree is off. Switch it on: stp enable.";
        }
        ok(t)
    }

    fn vrp_tracert(&mut self, d: usize, to: &str) -> Reply {
        let dst: Ip = to.parse().unwrap_or(Ip::UNSPECIFIED);
        let hops = self.traceroute(d, ProbeSpec { udp: true, timeout: 5_000_000, size: 40, ..ProbeSpec::to(dst) }, 3, 30);
        let mut t = format!(" traceroute to  {dst}({dst}), max hops: 30 ,packet length: 40,press CTRL_C to break");
        for (n, hop) in hops.iter().enumerate() {
            t += &format!("\n {:<2}", n + 1);
            let mut last = None;
            for p in hop {
                match p.from {
                    None => t += " *",
                    Some(ip) => {
                        if last != Some(ip) {
                            t += &format!(" {ip}");
                        }
                        last = Some(ip);
                        t += &format!(" {} ms{}", ms(p.us), if p.answer == Answer::Unreachable(1) { " !H" } else { "" });
                    }
                }
            }
        }
        ok(t)
    }

    /// Physical state, protocol state.
    fn vrp_state(&self, d: usize, i: usize) -> (&'static str, &'static str) {
        let f = &self.devices[d].ifaces[i];
        let up = self.up(d, i);
        let phy = if f.shutdown { "*down" } else if up { "up" } else { "down" };
        let proto = match (up, f.kind) {
            (true, PortKind::Loopback) => "up(s)",
            // A routed interface without an address has no IP protocol to be up.
            (true, _) if f.ips.is_empty() && !self.devices[d].is_switchport(i) => "down",
            (true, _) => "up",
            _ => "down",
        };
        (phy, proto)
    }

    fn vrp_display(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let one = |n: Option<&String>| -> Result<Vec<usize>, Reply> {
            match n {
                None => Ok(dev.ordered()),
                Some(n) => dev.iface(n).map(|i| vec![i]).ok_or_else(|| rejected("The interface does not exist.")),
            }
        };
        let rule = "-".repeat(80);
        let mut t: Vec<String> = vec![];
        match id {
            "d-ver" => {
                let what = match dev.kind {
                    Kind::Router => "router",
                    Kind::Switch => "layer 2 switch",
                    _ => "layer 3 switch",
                };
                t.push(format!("netzy {} simulated {what}, {} command dialect", env!("CARGO_PKG_VERSION"), dev.vendor.language()));
                t.push(format!("This is not {} software.", if dev.vendor == Vendor::Comware { "H3C or HPE" } else { "Huawei" }));
                let s = (self.now - dev.booted) / 1_000_000;
                t.push(format!("{} uptime is {} day, {} hour, {} minute", dev.hostname, s / 86_400, s / 3600 % 24, s / 60 % 60));
            }
            "d-log" => t.extend(dev.journal.iter().cloned()),
            "d-clock" => {
                let s = self.now / 1_000_000;
                t.push(format!("{:02}:{:02}:{:02}, simulated time since the lab started", s / 3600, s / 60 % 60, s % 60));
            }
            "d-cur" => t = config(dev, false),
            "d-cur-if" => match one(a.first()) {
                Ok(v) => {
                    t.push("#".into());
                    t.extend(iface_config(dev, v[0]));
                    t.push("return".into());
                }
                Err(r) => return r,
            },
            "d-saved" => match &dev.startup {
                Some(c) => t = c.clone(),
                None => return rejected("There is no correct configuration file!"),
            },
            "d-int" => {
                let list = match one(a.first()) {
                    Ok(l) => l,
                    Err(r) => return r,
                };
                for i in list {
                    let f = &dev.ifaces[i];
                    let (phy, proto) = self.vrp_state(d, i);
                    let word = if phy == "*down" { "Administratively DOWN" } else if phy == "up" { "UP" } else { "DOWN" };
                    t.push(format!("{} current state : {word}", f.name));
                    t.push(format!("Line protocol current state : {}", if proto == "up(s)" { "UP (spoofing)".into() } else { proto.to_uppercase() }));
                    t.push(format!("Description:{}", f.desc));
                    if dev.is_switchport(i) {
                        t.push(format!("Switch Port, PVID : {:>4}, TPID : 8100(Hex), The Maximum Frame Length is 9216", self.untagged_vlan(d, i)));
                    } else {
                        t.push("Route Port,The Maximum Transmit Unit is 1500".into());
                        t.push(match f.ips.first() {
                            Some(n) => format!("Internet Address is {n}"),
                            None => "Internet protocol processing : disabled".into(),
                        });
                    }
                    if f.tunnel.is_some() {
                        t.extend(self.tunnel_lines(d, i).into_iter().map(|l| l.trim_start().to_string()));
                    } else if f.kind != PortKind::Loopback {
                        t.push(format!("IP Sending Frames' Format is PKTFMT_ETHNT_2, Hardware address is {}", dashed(f.mac)));
                    }
                    if f.kind == PortKind::Physical {
                        t.push(format!("Speed : {}, Duplex: {}, Negotiation: {}", if f.speed == "auto" { "1000" } else { &f.speed }, if f.duplex == "half" { "HALF" } else { "FULL" }, if f.speed == "auto" && f.duplex == "auto" { "ENABLE" } else { "DISABLE" }));
                        t.push(format!("Input:  {} packets, {} bytes", f.count.rx, f.count.rx_bytes));
                        t.push(format!("Output:  {} packets, {} bytes", f.count.tx, f.count.tx_bytes));
                    }
                    t.push(String::new());
                }
            }
            "d-int-brief" if dev.vendor == Vendor::Comware => {
                let state = |i: usize| match self.vrp_state(d, i).0 {
                    "*down" => "ADM",
                    "up" => "UP",
                    _ => "DOWN",
                };
                t.push("Brief information on interfaces in route mode:\nLink: ADM - administratively down; Stby - standby\nProtocol: (s) - spoofing".into());
                t.push(format!("{:<21}{:<5}{:<9}{:<16}{}", "Interface", "Link", "Protocol", "Primary IP", "Description"));
                for i in dev.ordered().into_iter().filter(|&i| !dev.is_switchport(i)) {
                    let f = &dev.ifaces[i];
                    t.push(format!("{:<21}{:<5}{:<9}{:<16}{}", ge(&f.name), state(i), self.vrp_state(d, i).1.to_uppercase().replace("(S)", "(s)"), f.ips.first().map(|n| n.ip.to_string()).unwrap_or("--".into()), f.desc).trim_end().into());
                }
                if dev.kind.switches() {
                    t.push("\nBrief information on interfaces in bridge mode:\nLink: ADM - administratively down; Stby - standby\nSpeed: (a) - auto\nDuplex: (a)/A - auto; H - half; F - full\nType: A - access; T - trunk; H - hybrid".into());
                    t.push(format!("{:<21}{:<5}{:<8}{:<7}{:<5}{:<5}{}", "Interface", "Link", "Speed", "Duplex", "Type", "PVID", "Description"));
                    for i in (0..dev.ports).filter(|&i| dev.is_switchport(i)) {
                        let f = &dev.ifaces[i];
                        let up = self.up(d, i);
                        let speed = if f.speed != "auto" { format!("{}M", f.speed) } else if up { "1G(a)".into() } else { "auto".into() };
                        let duplex = match f.duplex.as_str() {
                            "full" => "F",
                            "half" => "H",
                            _ if up => "F(a)",
                            _ => "A",
                        };
                        let kind = match f.mode {
                            Mode::Trunk => "T",
                            Mode::Hybrid => "H",
                            _ => "A",
                        };
                        t.push(format!("{:<21}{:<5}{speed:<8}{duplex:<7}{kind:<5}{:<5}{}", ge(&f.name), state(i), self.untagged_vlan(d, i), f.desc).trim_end().into());
                    }
                }
            }
            "d-vlan-brief" => {
                t.push("Brief information about all VLANs:\nSupported Minimum VLAN ID: 1\nSupported Maximum VLAN ID: 4094\nDefault VLAN ID: 1".into());
                t.push(format!("{:<10}{:<33}{}", "VLAN ID", "Name", "Port"));
                for (v, name) in &dev.vlans {
                    let ports: Vec<String> = (0..dev.ports).filter(|&i| dev.is_switchport(i) && self.carries(d, i, *v)).map(|i| ge(&dev.ifaces[i].name)).collect();
                    let name = if *name == vlan_name(*v) { format!("VLAN {v:04}") } else { name.clone() };
                    let rows: Vec<String> = if ports.is_empty() { vec!["--".into()] } else { ports.chunks(3).map(|c| c.join("  ")).collect() };
                    t.push(format!("{v:<10}{name:<33}{}", rows[0]));
                    t.extend(rows[1..].iter().map(|r| format!("{:43}{r}", "")));
                }
            }
            "d-int-brief" => {
                t.push("PHY: Physical\n*down: administratively down\n(l): loopback\n(s): spoofing\nInUti/OutUti: input utility/output utility".into());
                t.push(format!("{:<28}{:<6}{:<9}{:>5}  {:>6}  {:>8}  {:>9}", "Interface", "PHY", "Protocol", "InUti", "OutUti", "inErrors", "outErrors"));
                for i in dev.ordered() {
                    let (p, q) = self.vrp_state(d, i);
                    t.push(format!("{:<28}{p:<6}{q:<9}{:>5}  {:>6}  {:>8}  {:>9}", dev.ifaces[i].name, "0%", "0%", 0, 0));
                }
                t.push(format!("{:<28}{:<6}{:<9}{:>5}  {:>6}  {:>8}  {:>9}", "NULL0", "up", "up(s)", "0%", "0%", 0, 0));
            }
            "d-int-desc" => {
                t.push("PHY: Physical\n*down: administratively down\n(s): spoofing".into());
                t.push(format!("{:<30}{:<8}{:<9}{}", "Interface", "PHY", "Protocol", "Description"));
                for i in dev.ordered() {
                    let (p, q) = self.vrp_state(d, i);
                    t.push(format!("{:<30}{p:<8}{q:<9}{}", ge(&dev.ifaces[i].name), dev.ifaces[i].desc).trim_end().into());
                }
            }
            "d-ip-brief" => {
                let list: Vec<usize> = dev.ordered().into_iter().filter(|&i| !dev.is_switchport(i)).collect();
                let count = |up: bool, proto: bool| {
                    let n = list.iter().filter(|&&i| (if proto { self.vrp_state(d, i).1 } else { self.vrp_state(d, i).0 }).starts_with("up") == up).count();
                    n + usize::from(up)
                };
                t.push("*down: administratively down\n^down: standby\n(l): loopback\n(s): spoofing".into());
                for (what, proto) in [("Physical", false), ("Protocol", true)] {
                    t.push(format!("The number of interface that is UP in {what} is {}", count(true, proto)));
                    t.push(format!("The number of interface that is DOWN in {what} is {}", count(false, proto)));
                }
                t.push(format!("\n{:<34}{:<21}{:<11}{}", "Interface", "IP Address/Mask", "Physical", "Protocol"));
                for i in list {
                    let f = &dev.ifaces[i];
                    let (p, q) = self.vrp_state(d, i);
                    t.push(format!("{:<34}{:<21}{p:<11}{q}", f.name, f.ips.first().map(|n| n.to_string()).unwrap_or("unassigned".into())));
                }
                t.push(format!("{:<34}{:<21}{:<11}{}", "NULL0", "unassigned", "up", "up(s)"));
            }
            "d-route" | "d-route-s" | "d-route-d" | "d-route-o" | "d-route-b" | "d-route-r" | "d-route-i" | "d-route-to" => {
                let to: Option<Ip> = a.first().and_then(|x| x.parse().ok()).filter(|_| id == "d-route-to");
                // What VRP lists for every address: the network, the address itself, the broadcast.
                let mut rows: Vec<(Net, &str, u8, &str, Ip, String, u32)> = vec![];
                let local = Ip::LOCALHOST;
                for r in self.table(d) {
                    let hop_iface = r.hop.map(|(i, _)| dev.ifaces[i].name.clone()).unwrap_or("NULL0".into());
                    match r.code {
                        'C' => {
                            let i = r.hop.map(|h| h.0).unwrap_or(0);
                            let me = dev.ifaces[i].ips.iter().find(|n| r.net.contains(n.ip)).map(|n| n.ip).unwrap_or(local);
                            rows.push((r.net, "Direct", 0, "D", if r.net.len == 32 { local } else { me }, hop_iface.clone(), 0));
                            if r.net.len < 31 {
                                rows.push((Net::new(r.net.broadcast(), 32), "Direct", 0, "D", local, hop_iface, 0));
                            }
                        }
                        'L' => rows.push((r.net, "Direct", 0, "D", local, hop_iface, 0)),
                        'R' => rows.push((r.net, "RIP", r.distance, "D", r.via.unwrap_or(Ip::UNSPECIFIED), hop_iface, r.metric)),
                        'i' => rows.push((r.net, if r.sub == "L1" { "ISIS-L1" } else { "ISIS-L2" }, r.distance, "D", r.via.unwrap_or(Ip::UNSPECIFIED), hop_iface, r.metric)),
                        'O' => rows.push((r.net, if r.sub == "E2" { "O_ASE" } else { "OSPF" }, r.distance, "D", r.via.unwrap_or(Ip::UNSPECIFIED), hop_iface, r.metric)),
                        'B' => rows.push((r.net, if self.bgp().paths.get(&d).is_some_and(|l| l.iter().any(|p| p.best && p.net == r.net && !p.external)) { "IBGP" } else { "EBGP" }, r.distance, if r.via == r.hop.and_then(|h| h.1) { "D" } else { "RD" }, r.via.unwrap_or(Ip::UNSPECIFIED), hop_iface, r.metric)),
                        _ => rows.push((r.net, "Static", r.distance, if r.out.is_none() { "RD" } else { "D" }, r.via.unwrap_or(Ip::UNSPECIFIED), hop_iface, 0)),
                    }
                }
                rows.push((Net::new(Ip::new(127, 0, 0, 0), 8), "Direct", 0, "D", local, "InLoopBack0".into(), 0));
                rows.push((Net::new(local, 32), "Direct", 0, "D", local, "InLoopBack0".into(), 0));
                rows.sort_by_key(|r| r.0);
                rows.dedup_by(|x, y| x.0 == y.0 && x.4 == y.4 && x.5 == y.5);
                match id {
                    "d-route-s" => rows.retain(|r| r.1 == "Static"),
                    "d-route-o" => rows.retain(|r| r.1.starts_with('O')),
                    "d-route-r" => rows.retain(|r| r.1 == "RIP"),
                    "d-route-i" => rows.retain(|r| r.1.starts_with("ISIS")),
                    "d-route-b" => rows.retain(|r| r.1.ends_with("BGP")),
                    "d-route-d" => rows.retain(|r| r.1 == "Direct"),
                    _ => {}
                }
                if let Some(ip) = to {
                    let best = rows.iter().filter(|r| r.0.contains(ip)).map(|r| r.0.len).max();
                    rows.retain(|r| r.0.contains(ip) && Some(r.0.len) == best);
                }
                let mut nets: Vec<Net> = rows.iter().map(|r| r.0).collect();
                nets.dedup();
                t.push(format!("Route Flags: R - relay, D - download to fib\n{}", "-".repeat(78)));
                t.push(match id {
                    "d-route-to" => "Routing Table : Public\nSummary Count : ".to_string() + &rows.len().to_string(),
                    _ => format!("Routing Tables: Public\n         Destinations : {:<9}Routes : {}", nets.len(), rows.len()),
                });
                t.push(format!("\n{:<20}{:<8}{:<5}{:<12}{:<4} {:<16}{}\n", "Destination/Mask", "Proto", "Pre", "Cost", "Flags", "NextHop", "Interface"));
                let mut before = None;
                for (net, proto, pre, flags, via, i, cost) in rows {
                    let name = if before == Some(net) { String::new() } else { format!("{:>15}/{:<2}", net.ip.to_string(), net.len) };
                    t.push(format!("{name:<20}{proto:<8}{pre:<5}{:<12}{flags:>4}  {:<16}{i}", cost, via.to_string()));
                    before = Some(net);
                }
            }
            "d-arp" => {
                t.push(format!("{:<16}{:<16}{:<10}{:<12}{:<14}\n{}", "IP ADDRESS", "MAC ADDRESS", "EXPIRE(M)", "TYPE", "INTERFACE", "-".repeat(78)));
                let mut rows: Vec<(Ip, Mac, String, &str, usize)> = vec![];
                for (i, f) in dev.ifaces.iter().enumerate().filter(|(i, f)| self.up(d, *i) && f.kind != PortKind::Loopback) {
                    rows.extend(f.ips.iter().map(|n| (n.ip, f.mac, String::new(), "I -", i)));
                }
                rows.extend(dev.arp.iter().map(|(ip, l)| (*ip, l.mac, (20u64.saturating_sub((self.now - l.at) / 60_000_000)).to_string(), "D-0", l.iface)));
                rows.sort_by_key(|r| r.0);
                let n = rows.len();
                for (ip, mac, age, kind, i) in rows {
                    t.push(format!("{:<16}{:<16}{age:<10}{kind:<12}{}", ip.to_string(), dashed(mac), ge(&dev.ifaces[i].name)));
                }
                let own = dev.ifaces.iter().enumerate().filter(|(i, f)| self.up(d, *i) && f.kind != PortKind::Loopback).map(|x| x.1.ips.len()).sum::<usize>();
                t.push(format!("{}\nTotal:{:<10}Dynamic:{:<8}Static:0     Interface:{own}", "-".repeat(78), n, n - own));
            }
            "d-mac" | "d-mac-vlan" | "d-mac-if" => {
                t.push("MAC address table of slot 0:".into());
                let head = format!("{:<16}{:<12}{:<8}{:<7}{:<16}{}", "MAC Address", "VLAN/", "PEVLAN", "CEVLAN", "Port", "Type");
                t.push(format!("{}\n{head}\n{:<16}{}\n{}", "-".repeat(79), "", "VSI/SI", "-".repeat(79)));
                let mut n = 0;
                for ((v, mac), l) in &dev.macs {
                    let skip = id == "d-mac-vlan" && v.to_string() != a[0] || id == "d-mac-if" && self.shown(d, l.iface) != a[0];
                    if !skip && self.now - l.at < MAC_AGE && self.up(d, l.iface) {
                        t.push(format!("{:<16}{v:<12}{:<8}{:<7}{:<16}dynamic", dashed(*mac), "-", "-", ge(self.shown(d, l.iface))));
                        n += 1;
                    }
                }
                t.push(format!("{}\nTotal matching items on slot 0 displayed = {n}", "-".repeat(79)));
            }
            "d-vlan" => {
                let want: Option<u16> = a.first().and_then(|v| v.parse().ok());
                if want.is_some_and(|v| !dev.vlans.contains_key(&v)) {
                    return rejected("The VLAN does not exist.");
                }
                let list: Vec<(&u16, &String)> = dev.vlans.iter().filter(|x| want.is_none_or(|w| w == *x.0)).collect();
                if want.is_none() {
                    t.push(format!("The total number of vlans is : {}", list.len()));
                }
                t.push(format!("{rule}\nU: Up;         D: Down;         TG: Tagged;         UT: Untagged;\nMP: Vlan-mapping;               ST: Vlan-stacking;\n#: ProtocolTransparent-vlan;    *: Management-vlan;\n{rule}\n"));
                t.push(format!("VID  Type    Ports\n{rule}"));
                for (v, _) in &list {
                    let mut first = format!("{v:<5}common  ");
                    for (tag, tagged) in [("UT", false), ("TG", true)] {
                        let ports: Vec<String> = (0..dev.ports)
                            .filter(|&i| dev.is_switchport(i) && self.carries(d, i, **v) && self.sends_tagged(d, i, **v) == tagged)
                            .map(|i| format!("{}({})", ge(&dev.ifaces[i].name), if self.up(d, i) { "U" } else { "D" }))
                            .collect();
                        for (k, row) in ports.chunks(4).enumerate() {
                            let row: String = row.iter().map(|p| format!("{p:<16}")).collect();
                            t.push(format!("{first}{} {}", if k == 0 { format!("{tag}:") } else { "   ".into() }, row.trim_end()));
                            first = " ".repeat(13);
                        }
                    }
                    if first.starts_with(|c: char| c.is_ascii_digit()) {
                        t.push(first.trim_end().into());
                    }
                }
                t.push(format!("\nVID  Status  Property      MAC-LRN Statistics Description\n{rule}"));
                for (v, n) in list {
                    t.push(format!("{v:<5}enable  default       enable  disable    {}", vlan_desc(*v, if *v == 1 && n == "default" { "VLAN 0001" } else { n })));
                }
            }
            "d-port" => {
                let list = match one(a.first()) {
                    Ok(l) => l,
                    Err(r) => return r,
                };
                t.push(format!("{:<24}{:<13}{:<6}{}\n{}", "Port", "Link Type", "PVID", "Trunk VLAN List", "-".repeat(79)));
                for i in list.into_iter().filter(|&i| dev.is_switchport(i)) {
                    let f = &dev.ifaces[i];
                    let (kind, vlans) = match f.mode {
                        Mode::Access => ("access", "-".into()),
                        Mode::Trunk => ("trunk", f.allowed.to_string().replace(',', " ")),
                        _ => ("hybrid", if f.allowed == Vlans::none() { "-".into() } else { f.allowed.to_string().replace(',', " ") }),
                    };
                    t.push(format!("{:<24}{kind:<13}{:<6}{vlans}", f.name, self.untagged_vlan(d, i)));
                }
            }
            _ => return err("unsupported", NOT_YET),
        }
        ok(t.join("\n").trim_end().to_string())
    }
}

fn split_pipe_any(line: &str) -> (&str, Option<&str>) {
    match line.find('|') {
        Some(i) => (line[..i].trim_end(), Some(line[i + 1..].trim())),
        None => (line, None),
    }
}

/// `GigabitEthernet 0/0/1` in two words becomes one.
fn join_types(s: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for w in s.split_whitespace() {
        match out.last_mut() {
            Some(l) if l.ends_with(|c: char| c.is_ascii_alphabetic()) => l.push_str(w),
            _ => out.push(w.into()),
        }
    }
    out
}

fn hybrid(f: &mut Iface) {
    f.mode = Mode::Hybrid;
    f.native = 1;
    f.allowed = Vlans::none();
    f.untagged = Vlans::none();
    f.untagged.set(1, true);
}

fn mask_len(s: &str) -> u8 {
    s.parse::<Ip>().ok().and_then(len_of).or_else(|| s.parse().ok()).unwrap_or(32)
}

/// `024e-5a00-0101`, the way Huawei writes it.
fn dashed(m: Mac) -> String {
    m.dotted().replace('.', "-")
}

static HELP: &[(&str, &str)] = &[
    ("community-filter", "Lists of communities: marks on routes"), ("community-list", "Lists of communities: marks on routes"), ("community", "Marks of routes"), ("advance", "Looks at both addresses, the protocol and the ports"),
    ("maximum", "How many at most"), ("load-balancing", "Use several equally good ways at once"), ("balance", "Use several equally good ways at once"), ("ebgp", "To other networks"), ("ibgp", "Inside the own network"), ("<1-64>", "How many at most"),
    ("rip", "RIP: routers tell their neighbours how many hops away a network is"), ("isis", "IS-IS: every router knows the whole map, like OSPF"), ("<1-16777214>", "Cost"), ("<0-16777214>", "Metric the others get"), ("database", "All networks it knows"), ("lsdb", "The descriptions of all routers"), ("cost-style", "How large a cost may be"), ("wide", "Large costs"), ("narrow", "Costs up to 63"), ("is-level", "On which levels this router works"), ("level-1", "Inside its own area"), ("level-2", "Between the areas"), ("level-1-2", "Both"), ("network-entity", "Address of this router: area, system ID and 00, like 49.0001.0000.0000.0001.00"), ("default-route", "The default route"), ("originate", "Announce the default route to the others"), ("isis silent", "Announce the network, but look for no neighbours there"),
    ("ip-prefix", "Networks by their address and length"), ("prefix-list", "Networks by their address and length"), ("index", "Its place in the order"), ("greater-equal", "This length or longer"), ("less-equal", "This length or shorter"), 
    ("lldp", "Devices of all vendors tell their neighbours who they are"), ("lldp enable", "Speak LLDP"), ("admin-status", "Whether the port speaks, listens or both"), ("tx", "Only tell"), ("rx", "Only listen"), ("txrx", "Tell and listen"), ("neighbor", "Who is at the other end"), ("neighbor-information", "Who is at the other end"), ("list", "One line for each"), ("local", "What this device says of itself"), ("local-information", "What this device says of itself"), ("status", "Whether it is on"),
    ("internal", "In the same AS"), ("external", "In another AS"), ("peer WORD", "A group of neighbours"), ("password", "The secret both sides sign with"), ("timer", "How often a sign of life comes, and how long to wait for one"), ("keepalive", "Seconds between two signs of life"), ("hold", "Seconds without one until the session is over"), ("<0-21845>", "Seconds"),
    ("keep-all-routes", "Keep what the rules refuse, to look at it"), ("reflect-client", "Pass on to it what others inside the AS say"), ("advertise-community", "Send communities along"), ("route-policy", "Which routes, and what changes about them"), ("import", "What comes in"), ("export", "What goes out"), ("ipv4-unicast", "Tell every neighbour IPv4 routes"), ("synchronization", "Wait for the routing protocol inside"), ("automatic", "Classful ones"),
    ("aggregate", "Many networks told as one"), ("detail-suppressed", "Only the large one, not its parts"), ("node", "Its place in the order"), ("if-match", "Which routes this step is about"), ("apply", "What changes about them"), ("local-preference", "Which way out the whole AS prefers; the highest wins"), ("apply cost", "Which way in is offered first (MED); the lowest wins"), ("as-path", "The AS to add in front; they make the way look longer"), ("next-hop", "Where to send the packets"), ("ip-address", "An address"), 
    ("refresh", "Ask for the routes again"), ("advertised-routes", "What this router tells it"), ("received-routes", "What it says"), 
    ("ipv6", "Internet Protocol version 6"), ("X:X::X", "IPv6 address"), ("X:X::X/N", "IPv6 network with its length, 2001:db8:1::/64"), ("neighbors", "Which IPv6 address has which MAC address"), 
    ("eui-64", "The second half comes from the MAC address"), ("link-local", "Only for this cable"), ("nd", "Finding neighbours"), ("ra", "Telling computers the network"),
    ("ospfv3", "OSPF for IPv6"), ("ipv6 address X:X::X/N", "Address with the length of its network, 2001:db8:1::1/64"),
    ("ipv6 route-static", "Static route"), ("<0-128>", "Length of the network"), ("<1-128>", "Length of the network"), ("ipv6 enable", "Speak IPv6 on this interface"), ("address auto", "Without writing an address"), ("auto global", "Take what a router tells"), ("auto link-local", "Only the address for this cable"),
    ("halt", "Keep it to yourself"), ("silent", "Announce the network, but look for no neighbours there"), ("reset ipv6", "Internet Protocol version 6"), ("neighbors all", "All of them"),
    ("bgp", "Border Gateway Protocol: networks of different owners tell each other what they reach"), ("<1-4294967295>", "Number of an AS"), ("ipv4-family", "Settings for IPv4"), ("address-family", "Settings for IPv4"), ("ipv4", "IPv4"), ("unicast", "Ordinary traffic"),
    ("peer", "A router this one talks BGP with"), ("as-number", "The number of the AS it belongs to"), ("peer A.B.C.D enable", "Tell it routes"), ("ignore", "Do not talk to it for now"), ("ebgp-max-hop", "It may be several routers away"), ("connect-interface", "Speak from the address of this interface"),
    ("next-hop-local", "Tell it to send everything to this router"), ("preferred-value", "Ways over this neighbour are preferred, the highest wins"), ("<0-65535>", "A number"), ("peer A.B.C.D default-route-advertise", "Give it a default route"), ("<0-32>", "Length of the mask"), ("import-route ospf", "Tell what OSPF knows"),
    ("vrrp", "Several routers share one gateway address"), ("vrid", "Number of the group"), ("<1-255>", "A number"), ("virtual-ip", "The address the computers know"), ("vrrp vrid <1-255> priority", "The highest priority becomes the gateway"), ("<1-254>", "The highest wins"), ("preempt-mode", "Take the place back after a failure"), ("protocol bgp", "Only routes of BGP"),
    ("to", "Up to this one"), ("force", "Without asking"), ("global", "On the whole switch"), ("statistics", "Numbers"), ("vlan-type", "VLAN of a subinterface"), ("link-mode", "Layer 2 or layer 3"),
    ("bridge", "Layer 2: a switch port"), ("route", "Layer 3: a routed port"), ("permit", "VLANs that may use the trunk"), ("port access", "VLAN of an access port"), ("hybrid vlan LINE", "VLAN numbers, then tagged or untagged"),
    ("Vlan-interface", "Layer 3 interface of a VLAN"), ("stp", "Spanning tree: no loops between switches"), ("disable", "Switch off"), ("mode", "Which spanning tree protocol"), ("mode stp", "The first one, 802.1D"),
    ("rstp", "The fast one, 802.1w"), ("mstp", "VLANs in groups, 802.1s"), ("priority", "The lowest priority wins"), ("root", "Make this switch the root of the tree"),
    ("primary", "The root itself"), ("secondary", "The root when the first one fails"), ("instance", "A group of VLANs; netzy has only the group 0"), ("<0-0>", "The group 0"),
    ("cost", "Cost of the way through this interface"), ("stp port", "Settings of the port"), ("edged-port", "Only a computer is connected here"),
    ("ospf", "Open Shortest Path First: routers tell each other their networks"), ("router-id", "The name of this router in OSPF, written as an address"),
    ("area", "The OSPF area, 0 is the backbone"), ("silent-interface", "Announce the network, but look for no neighbours there"), ("silent-interface all", "All interfaces"),
    ("default-route-advertise", "Announce the default route to the others"), ("always", "Even without having a default route"), ("import-route", "Announce routes of another origin"),
    ("network", "Networks that take part, with a wildcard mask"), ("dr-priority", "Priority when the designated router is chosen"), ("peer", "The neighbours in OSPF"),
    ("routing", "Routes learned from OSPF"), ("<1-65535>", "Number"), ("ospf <1-65535>", "Process number, only used inside this device"), ("cost <1-65535>", "Cost"),
    ("<0-4294967295>", "Area number"), ("<0-61440>", "A multiple of 4096"), ("<0-240>", "A multiple of 16"), ("<0-255>", "Priority, 0 never becomes the designated router"),
    ("<1-200000000>", "Cost"), ("<cr>", ""), ("system-view", "Enter the system view"), ("quit", "Exit from the current view"), ("return", "Enter the user view"),
    ("save", "Save the current configuration"), ("reset", "Clear information"), ("saved-configuration", "The configuration for the next start"),
    ("reboot", "Restart the device"), ("fast", "Restart without saving"), ("arp", "ARP table"), ("reset arp", "Clear ARP entries"), ("all", "All entries"),
    ("dynamic", "Learned entries"), ("counters", "Clear statistics"), ("terminal", "Terminal functions"), ("monitor", "Show messages on this terminal"),
    ("screen-length", "Lines on one screen"), ("temporary", "For this session only"), ("undo", "Cancel a setting"), ("ping", "Send echo requests"),
    ("tracert", "Trace the route to a host"), ("display", "Show information"), ("version", "Software and hardware"), ("clock", "Simulated time"), ("logbuffer", "Messages of the device"),
    ("history-command", "Commands of this session"), ("current-configuration", "The configuration in use"), ("this", "The configuration of this view"),
    ("interface", "Interfaces"), ("brief", "Summary"), ("description", "Descriptions"), ("ip", "IP settings"), ("routing-table", "Routing table"),
    ("protocol", "Routes of one origin"), ("static", "Static routes"), ("direct", "Connected networks"), ("vlan", "Virtual LANs"), ("port", "Port settings"),
    ("mac-address", "MAC address table"), ("sysname", "Name of the device"), ("header", "Text shown at login"), ("shell", "After login"),
    ("information", "The text, between two equal characters"), ("info-center", "Messages of the system"), ("enable", "Switch on"),
    ("port-group", "Several ports at once"), ("group-member", "The ports, for example g0/0/1 to g0/0/4"), ("batch", "Many VLANs at once, for example 10 20 30 to 40"),
    ("route-static", "Static routes"), ("preference", "How much the route is trusted, 60 by default"), ("name", "Name of the VLAN"),
    ("shutdown", "Switch the interface off"), ("address", "IP address"), ("sub", "One more address"), ("negotiation", "Speed and duplex by agreement"),
    ("auto", "Automatic"), ("speed", "Speed in Mbit/s"), ("duplex", "Duplex mode"), ("full", "Full duplex"), ("half", "Half duplex"),
    ("dot1q", "802.1Q"), ("termination", "End the VLAN on this subinterface"), ("vid", "VLAN number"), ("broadcast", "ARP broadcasts of a subinterface"),
    ("portswitch", "Layer 2 port"), ("undo portswitch", "Make this a routed port"), ("link-type", "Kind of port"), ("access", "For one computer, one VLAN"),
    ("trunk", "Between switches, many VLANs"), ("hybrid", "Tagged and untagged VLANs, freely chosen"), ("default", "VLAN of an access port"),
    ("allow-pass", "VLANs that may use the trunk"), ("pvid", "VLAN of frames without a tag"), ("tagged", "Sent with a tag"), ("untagged", "Sent without a tag"),
    ("WORD", "Text without spaces"), ("LINE", "Text to the end of the line"), ("ping LINE", "[-c COUNT] [-s SIZE] [-a SOURCE] ADDRESS"),
    ("batch LINE", "VLAN numbers, for example 10 20 30 to 40"), ("vlan LINE", "VLAN numbers, for example 10 20 30 to 40, or all"),
    ("group-member LINE", "Ports, for example g0/0/1 to g0/0/4"), ("A.B.C.D", "IP address"), ("MASK", "Mask or its length, 255.255.255.0 or 24"),
    ("Eth-Trunk", "Several cables as one"), ("Bridge-Aggregation", "Several cables as one, between switch ports"), ("Route-Aggregation", "Several cables as one, with an address"),
    ("GigabitEthernet", "Gigabit Ethernet interface"), ("LoopBack", "Loopback interface"), ("NULL", "Discards everything"), ("Vlanif", "Layer 3 interface of a VLAN"),
    ("<1-4094>", "VLAN number"), ("<1-255>", "Preference"), ("<0-512>", "Lines, 0 for no limit"), ("<10-1000>", "10, 100 or 1000"),
    ("acl", "Access lists: which packets may pass"),
    ("dhcp", "Addresses for computers, given by this device"),
    ("enable", "Switch it on"),
    ("pool", "Addresses to give away"),
    ("ip-pool", "Addresses to give away"),
    ("mask", "Mask of the network"),
    ("<8-30>", "Length of the mask"),
    ("gateway-list", "Gateway the computers are told"),
    ("dns-list", "Name server the computers are told"),
    ("excluded-ip-address", "Addresses that are never given away"),
    ("forbidden-ip", "Addresses that are never given away"),
    ("lease", "How long an address is lent"),
    ("expired", "How long an address is lent"),
    ("day", "Days"),
    ("<0-999>", "Days"),
    ("<0-365>", "Days"),
    ("unlimited", "For ever"),
    ("domain-name", "Domain the computers are told"),
    ("select", "Who answers questions for an address here"),
    ("global", "The address pools of this device"),
    ("relay", "Another server; questions are passed on"),
    ("server", "The device that gives addresses"),
    ("server-ip", "Address of the server"),
    ("server-address", "Address of the server"),
    ("nat", "Many computers behind one address"),
    ("nat outbound", "Who is translated: an access list"), ("nat server", "A door from outside to one device inside"), ("server", "A door from outside to one device inside"), ("global", "What is asked from outside"),
    ("inside", "The device inside"), ("current-interface", "The address of this interface"), ("nat server protocol", "TCP or UDP"),
    ("tcp", "TCP"), ("udp", "UDP"), ("eth-trunk", "Several cables as one"), ("trunkport", "Take a port into this bundle"), ("mode", "How the members find out about the other end"), ("lacp", "Both ends agree by messages"), ("lacp-static", "The same, in older words"),
    ("manual", "Without asking the other end"), ("load-balance", "Share the traffic among the cables"), ("<1-128>", "Number of the bundle"), ("link-aggregation", "Several cables as one"), ("group", "The bundle this port belongs to"),
    ("dynamic", "Both ends agree by messages (LACP)"), ("link-aggregation mode", "How the members find out about the other end"), ("summary", "In short"), ("verbose", "Everything"),
    ("session", "Conversations that are translated now"),
    ("used", "Addresses that were given away"),
    ("ip-in-use", "Addresses that were given away"),
    ("number", "By number"),
    ("rule", "A rule: permit or deny, what, from where, to where"),
    ("rule permit", "Let packets through"),
    ("deny", "Stop packets"),
    ("traffic-filter", "Check packets of this interface against a list"),
    ("packet-filter", "Check packets of this interface against a list"),
    ("inbound", "Packets coming in"),
    ("outbound", "Packets going out"),
    ("acl name", "A list with a name"),
    ("packet-filter name", "A list with a name"),
    ("advanced", "Looks at source, destination and protocol"),
    ("basic", "Looks at the source only"),
    ("<2000-3999>", "2000-2999 looks at the source, 3000-3999 at everything"),
    ("<3000-3999>", "Number of an advanced list"),
    ("<2000-2999>", "Number of a basic list"),
    ("<0-4294967294>", "Number of the rule, the lowest is asked first"),
    ("ike", "Internet Key Exchange: both ends agree on a key"),
    ("ipsec", "Encrypt packets"),
    ("sa", "Agreements that are in use"),
    ("tunnel", "Packets inside other packets"),
    ("tunnel-protocol", "What this tunnel speaks"),
    ("gre", "Wrap packets, without encryption"),
    ("tunnel-protocol ipsec", "Encrypt packets"),
    ("source", "Where the tunnel begins: an address or interface of this device"),
    ("destination", "Address of the other end"),
    ("profile", "Everything that belongs to one kind of encryption"),
    ("proposal", "What this device proposes to the other end"),
    ("peer", "The other end"),
    ("keychain", "Keys, each for one address"),
    ("transform-set", "How packets are protected"),
    ("isakmp", "The key is agreed on with IKE"),
    ("encryption-algorithm", "The cipher"),
    ("authentication-algorithm", "The checksum that nobody can forge"),
    ("authentication-method", "How the two ends know each other"),
    ("pre-share", "Both know the same key"),
    ("integrity-algorithm", "The checksum of IKE version 2"),
    ("prf", "How keys are made in IKE version 2"),
    ("dh", "The group for the exchange of keys: group14 or higher"),
    ("sa duration", "How long an agreement holds"),
    ("duration", "How long an agreement holds"),
    ("<60-604800>", "Seconds"),
    ("transform", "The protocol that protects"),
    ("esp", "Encrypt and check"),
    ("encapsulation-mode", "What of a packet is protected"),
    ("transport", "The packet of the tunnel keeps its head"),
    ("encapsulation-mode tunnel", "The whole packet gets a new head"),
    ("version", "Version of IKE"),
    ("<1-2>", "1 or 2"),
    ("pre-shared-key", "The key that both know"),
    ("cipher", "The key is kept encrypted"),
    ("simple", "The key is typed as it is"),
    ("key", "The key itself"),
    ("ike-proposal", "The proposal for the agreement"),
    ("remote-address", "Address of the other end"),
    ("ike-peer", "The other end"),
    ("ike-profile", "The other end and its key"),
    ("pfs", "New keys come from a new exchange: dh-group14"),
    ("match", "Whom this is for"),
    ("remote", "The other end"),
    ("identity", "How it names itself"),
    ("address", "An address"),
    ("protection", "Encrypt this tunnel"),
    ("interface mode", "What the tunnel speaks"),
    ("<1-99>", "Number of the proposal, the lowest is asked first"),
];

pub(crate) fn help_text(line: &str, word: &str) -> &'static str {
    let full = format!("{} {word}", line.trim_end()).to_lowercase();
    HELP.iter()
        .filter(|(k, _)| *k == word || full.ends_with(&format!(" {}", k.to_lowercase())))
        .max_by_key(|(k, _)| k.len())
        .map(|(_, v)| *v)
        .unwrap_or("")
}

/// The commands between two configurations of Huawei or HPE: `goal` is what comes out.
pub(crate) fn between(old: &[String], new: &[String]) -> Vec<String> {
    type Part = (String, Vec<String>);
    let all_or = |s: &str| if s == "all" { Some(Vlans::all()) } else { vlan_list(s) };
    let split = |t: &[String]| -> Vec<Part> {
        let mut out: Vec<Part> = vec![];
        for l in t.iter().filter(|l| *l != "#" && *l != "return") {
            match l.strip_prefix("  ").map(|x| (x, true)).or(l.strip_prefix(' ').map(|x| (x, false))) {
                // Networks of an OSPF area carry their area with them.
                Some((x, true)) => {
                    let own = &mut out.last_mut().unwrap().1;
                    let area = own.iter().rev().find(|a| a.starts_with("area ") || a.starts_with("address-family ")).cloned().unwrap_or_default();
                    let area = area.split('\n').next().unwrap_or("").to_string();
                    own.push(format!("{area}\n{x}"));
                }
                Some((x, false)) => out.last_mut().unwrap().1.push(x.into()),
                None => out.push((l.clone(), vec![])),
            }
        }
        out
    };
    let words = |l: &str, n: usize| l.split(' ').take(n).collect::<Vec<_>>().join(" ");
    // What stays the same when only the value changes.
    let key = |l: &str| -> String {
        match l.split(' ').next().unwrap_or("") {
            "ospf" | "bgp" | "rip" | "isis" => words(l, 2),
            "ipsec" if l.ends_with(" isakmp") => words(l, 3),
            "interface" if l.contains(" mode ") => words(l, 2),
            "acl" if l.starts_with("acl ipv6 ") => l.trim_end_matches(" advance").into(),
            "acl" if l.contains(" name ") => l.split(" name ").nth(1).map(|n| format!("acl name {}", words(n, 1))).unwrap_or_default(),
            "acl" => format!("acl {}", l.rsplit(' ').next().unwrap_or("")),
            "sysname" | "header" => words(l, 1),
            "stp" => words(l, if l.contains(" instance ") { 4 } else { 2 }),
            "ip" if l.starts_with("ip pool ") => words(l, 3),
            "ip" if l.starts_with("ip ip-prefix ") || l.starts_with("ip prefix-list ") || l.starts_with("ip community-") => l.into(),
            // Another next router is another route.
            "ip" if l.starts_with("ip route-static ") => l.split(" preference ").next().unwrap().into(),
            "ip" => words(l, 4),
            _ => l.to_string(),
        }
    };
    let stem = |l: &str| -> String {
        if l.starts_with("vrrp vrid ") {
            return words(l, if l.contains(" virtual-ip ") { 5 } else { 4 });
        }
        if l.starts_with("peer ") {
            // Rules are taken away with their name and direction.
            let rule = [" route-policy ", " ip-prefix ", " prefix-list "].iter().any(|w| l.contains(w));
            return words(l, if l.contains(" as-number ") { 2 } else if rule { 9 } else { 3 });
        }
        if l.starts_with("group ") || l.starts_with("lldp admin-status") {
            return words(l, 2);
        }
        if l.starts_with("aggregate ") || l.starts_with("apply ip-address ") || l.starts_with("if-match ip address ") {
            return words(l, if l.starts_with("apply") { 3 } else if l.starts_with("i") { 4 } else { 3 });
        }
        if l.starts_with("apply ") || l.starts_with("if-match ") || l.starts_with("timer ") {
            return words(l, if l.starts_with("timer") { 1 } else { 2 });
        }
        // A network of BGP, not of a pool.
        if l.starts_with("network ") && !l.contains(" mask ") {
            return l.into();
        }
        if l.starts_with("pre-shared-key address ") || l.starts_with("match remote ") {
            return words(l, if l.starts_with("p") { 3 } else { 5 });
        }
        if l.starts_with("import-route ") && l.contains(" cost ") {
            return l.split(" cost ").next().unwrap().into();
        }
        for s in ["balance ebgp", "balance ibgp", "balance", "maximum load-balancing ebgp", "maximum load-balancing ibgp", "maximum load-balancing", "network-entity", "is-level", "cost-style", "version", "isis cost", "tunnel-protocol", "source", "destination", "tunnel protection ipsec profile", "ipsec profile", "encapsulation-mode", "pre-shared-key", "ike-proposal", "remote-address", "ike-peer", "proposal", "pfs", "transform-set", "ike-profile", "keychain", "encryption-algorithm", "authentication-algorithm", "dh", "esp encryption-algorithm", "esp authentication-algorithm", "mode", "eth-trunk", "port link-aggregation group", "link-aggregation mode", "gateway-list", "network", "dns-list", "description", "name", "speed", "duplex", "port link-type", "port default vlan", "port access vlan", "port trunk pvid vlan", "port hybrid pvid vlan", "stp cost", "stp port priority", "stp edged-port", "ospf cost", "ospf dr-priority", "traffic-filter inbound ipv6 acl", "traffic-filter outbound ipv6 acl", "traffic-filter inbound", "traffic-filter outbound", "default-route-advertise", "import-route static", "import-route direct"] {
            if l == s || l.starts_with(&format!("{s} ")) {
                return s.into();
            }
        }
        if l.starts_with("rule ") {
            return words(l, 2);
        }
        l.into()
    };
    let inside = |l: &str| l.starts_with("area ") || l.starts_with("address-family ");
    let undo = |l: &str| match l.strip_prefix("undo ") {
        Some(x) => x.to_string(),
        None if l.starts_with("route-policy ") => format!("undo {} {}", words(l, 2), l.split(' ').skip(3).collect::<Vec<_>>().join(" ")),
        None if l == "port link-mode route" => "port link-mode bridge".into(),
        None => format!("undo {}", stem(l)),
    };
    let numbers = |t: &[Part], head: &str| t.iter().find_map(|p| p.0.strip_prefix(head)).and_then(all_or).unwrap_or(Vlans::none());
    let only = |a: &Vlans, b: &Vlans| {
        let mut x = Vlans::none();
        a.iter().filter(|v| !b.has(*v)).for_each(|v| x.set(v, true));
        x
    };
    let (old, mut new) = (split(old), split(new));
    // A port without settings is not mentioned, and still there.
    for (h, _) in &old {
        let real = h.strip_prefix("interface ").is_some_and(|n| !n.contains('.') && !["vlan", "loop", "null", "tunnel", "eth-trunk", "bridge-aggregation", "route-aggregation"].iter().any(|w| n.to_lowercase().starts_with(w)));
        if real && !new.iter().any(|n| n.0 == *h) {
            new.push((h.clone(), vec![]));
        }
    }
    let (mut away, mut out): (Vec<String>, Vec<String>) = Default::default();
    let mut late: Vec<String> = vec![];
    let mut parts: Vec<String> = vec![];
    let (was, will) = (numbers(&old, "vlan batch "), numbers(&new, "vlan batch "));
    if only(&will, &was) != Vlans::none() {
        out.push(format!("vlan batch {}", vlan_text(&only(&will, &was))));
    }
    if only(&was, &will) != Vlans::none() {
        late.push(format!("undo vlan batch {}", vlan_text(&only(&was, &will))));
    }
    // Interfaces can only join a process that exists.
    for (h, _) in new.iter().filter(|n| (n.0.starts_with("ospf ") || n.0.starts_with("rip ") || n.0.starts_with("isis ")) && !old.iter().any(|o| key(&o.0) == key(&n.0))) {
        out.extend([h.clone(), "quit".into()]);
    }
    for (h, _) in old.iter().filter(|o| !o.0.starts_with("vlan batch ") && !new.iter().any(|n| key(&n.0) == key(&o.0))) {
        let k = key(h);
        let l = match k.split(' ').next().unwrap_or("") {
            // Gone with the list above.
            "vlan" if was != Vlans::none() => {
                if will.has(k[5..].parse().unwrap_or(0)) {
                    late.extend([h.clone(), "undo description".into(), "quit".into()]);
                }
                continue;
            }
            "vlan" => {
                late.push(undo(&k));
                continue;
            }
            // A bundle goes when nobody is in it any more.
            "interface" if crate::lag::number_of(k.trim_start_matches("interface ")).is_some() => {
                late.push(undo(&k));
                continue;
            }
            // From the profile back to what it is made of, once no tunnel uses it any more.
            "ipsec" | "ike" => {
                parts.insert(0, format!("undo {k}"));
                continue;
            }
            "sysname" => "undo sysname".into(),
            "header" => "undo header shell".into(),
            "bgp" => "undo bgp".into(),
            "acl" | "ospf" | "rip" | "isis" => {
                late.push(undo(&k));
                continue;
            }
            "ip" if h.starts_with("ip pool ") => undo(&k),
            "ip" if h.starts_with("ip ip-prefix ") || h.starts_with("ip prefix-list ") => format!("undo {}", words(h, 5)),
            "ip" => {
                // The next hop belongs to it, what follows does not.
                let w: Vec<&str> = h.split(' ').collect();
                let n = w.iter().position(|x| ["preference", "description", "tag"].contains(x)).unwrap_or(w.len());
                format!("undo {}", w[..n].join(" "))
            }
            _ => undo(&k),
        };
        away.push(l);
    }
    late.extend(parts);
    // Subinterfaces and virtual interfaces go before the rest.
    away.sort_by_key(|l| !l.starts_with("undo interface"));
    for (h, own) in new.iter().filter(|n| !n.0.starts_with("vlan batch ")) {
        let had = old.iter().find(|o| key(&o.0) == key(h));
        let none = vec![];
        let before = had.map(|o| &o.1).unwrap_or(&none);
        let mut c: Vec<String> = vec![];
        let mut say = |l: &str, off: bool| match l.split_once('\n') {
            Some((area, x)) => c.extend([area.to_string(), if off { undo(x) } else { x.to_string() }, "quit".into()]),
            None if inside(l) && !off && own.iter().any(|o| o.starts_with(&format!("{l}\n"))) => {}
            None if inside(l) && !off => c.extend([l.to_string(), "quit".into()]),
            None => c.push(if off { undo(l) } else { l.to_string() }),
        };
        let lists = ["port trunk allow-pass vlan ", "port trunk permit vlan ", "port hybrid tagged vlan ", "port hybrid untagged vlan "];
        for l in before.iter().rev().filter(|l| !own.contains(l)) {
            let same = own.iter().any(|n| stem(n) == stem(l) && stem(l) != **l);
            let gone_with = l.split_once('\n').is_some_and(|x| !own.iter().any(|o| o == x.0) && before.iter().any(|o| o == x.0));
            // The number comes from its group now.
            let joined = l.starts_with("peer ") && l.contains(" as-number ") && own.iter().any(|o| o.starts_with(&format!("{} group ", words(l, 2))));
            if !same && !gone_with && !joined && !lists.iter().any(|p| l.starts_with(p) && own.iter().any(|o| o.starts_with(p))) {
                say(l, true);
            }
        }
        for l in own.iter().filter(|l| !before.contains(l)) {
            if let Some(p) = lists.iter().find(|p| l.starts_with(**p)) {
                if let (Some(h), Some(w)) = (before.iter().find_map(|x| x.strip_prefix(*p)).and_then(all_or), l.strip_prefix(*p).and_then(all_or)) {
                    if only(&h, &w) != Vlans::none() {
                        say(&format!("undo {p}{}", vlan_text(&only(&h, &w))), false);
                    }
                    if only(&w, &h) != Vlans::none() {
                        say(&format!("{p}{}", vlan_text(&only(&w, &h))), false);
                    }
                    continue;
                }
            }
            say(l, false);
        }
        let told = ["ospf ", "rip ", "isis "].iter().any(|w| h.starts_with(w)) && had.is_none();
        if !told && had.is_none_or(|x| x.0 != *h) || !c.is_empty() {
            out.push(h.clone());
            out.extend(c);
            if h.split(' ').next().is_some_and(|w| ["interface", "vlan", "acl", "ospf", "rip", "isis", "bgp", "route-policy"].contains(&w)) || h.starts_with("ip pool ") || h.starts_with("dhcp server ip-pool ") {
                out.push("quit".into());
            }
        }
    }
    away.extend(out);
    away.extend(late);
    if !away.is_empty() {
        away.insert(0, "system-view".into());
        away.push("return".into());
    }
    away
}
