// Package schema defines the shared SRX-style configuration hierarchy used by
// command parsing, completion, context navigation and scoped rendering.
package schema

import (
	"fmt"
	"sort"
	"strings"
)

// Kind describes how a schema node consumes command tokens.
type Kind int

const (
	// KindKeyword matches a keyword and descends into its children.
	KindKeyword Kind = iota
	// KindInstance matches a keyword followed by one value token.
	KindInstance
	// KindLeaf matches a keyword and an optional/required value token.
	KindLeaf
	// KindFlag matches a keyword without a value token.
	KindFlag
	// KindValue is an anonymous placeholder that consumes one token.
	KindValue
)

// Node is one configuration hierarchy element.
type Node struct {
	Name       string
	Aliases    []string
	Desc       string
	Kind       Kind
	ValueLabel string
	Dynamic    string
	Values     []string
	ValueDesc  string
	Trailing   bool
	Children   []*Node
	Legacy     bool
	// Respelled marks a statement whose aliases are earlier spellings of its
	// name. A prefix of both the name and such an alias resolves to the name
	// instead of being ambiguous.
	Respelled bool
}

// NeedsValue reports whether a leaf consumes a value token.
func (n *Node) NeedsValue() bool {
	return n.ValueLabel != "" || n.Dynamic != "" || len(n.Values) > 0
}

// Segment is one logical hierarchy level in a walked path.
type Segment struct {
	Node   *Node
	Tokens []string
	Leaf   bool
}

// WalkResult is the result of walking tokens through the hierarchy.
type WalkResult struct {
	Path      []string
	Canonical []string
	Segments  []Segment
	Current   *Node
	Pending   *Node
	Leaf      *Node
}

// Candidate is one completion candidate.
type Candidate struct {
	Text string
	Desc string
}

// Lookup resolves dynamic completion values by kind and current path.
type Lookup func(kind string, path []string) []string

// staticRoutes is the "static" subtree shared by routing-options and
// routing-instances <name> routing-options.
func staticRoutes() *Node {
	return kw("static", "static routes",
		inst("route", "prefix", "", "static route",
			leaf("next-hop", "ip", "", "next hop"),
			leaf("next-table", "table", "", "routing table that looks the destination up again (inet.0, <instance>.inet.0)"),
			leaf("distance", "1..255", "", "administrative distance"),
			flag("bfd", "BFD monitoring"),
		),
	)
}

func kw(name, desc string, children ...*Node) *Node {
	return &Node{Name: name, Desc: desc, Kind: KindKeyword, Children: children}
}

func inst(name, value, dynamic, desc string, children ...*Node) *Node {
	return &Node{Name: name, Desc: desc, Kind: KindInstance, ValueLabel: value, Dynamic: dynamic, ValueDesc: value, Children: children}
}

func leaf(name, value, dynamic, desc string, values ...string) *Node {
	return &Node{Name: name, Desc: desc, Kind: KindLeaf, ValueLabel: value, Dynamic: dynamic, ValueDesc: value, Values: values}
}

func trailingLeaf(name, value, dynamic, desc string, values ...string) *Node {
	n := leaf(name, value, dynamic, desc, values...)
	n.Trailing = true
	return n
}

func flag(name, desc string) *Node {
	return &Node{Name: name, Desc: desc, Kind: KindFlag}
}

func value(dynamic, desc string, children ...*Node) *Node {
	return &Node{Kind: KindValue, Dynamic: dynamic, Desc: desc, ValueDesc: desc, Children: children}
}

func alias(n *Node, names ...string) *Node {
	n.Aliases = append(n.Aliases, names...)
	return n
}

func respelled(n *Node, names ...string) *Node {
	n.Aliases = append(n.Aliases, names...)
	n.Respelled = true
	return n
}

func legacy(n *Node) *Node {
	n.Legacy = true
	return n
}

func boolLeaf(name, desc string) *Node {
	return leaf(name, "true|false", "", desc, "true", "false")
}

var root = build()

// JunosDefaultsApplication is the application a policy names for the default
// ports of its dynamic applications.
const JunosDefaultsApplication = "junos-defaults"

// DynamicApplications returns the applications the dataplane identifies, in
// sorted order. The configuration keeps their numbers and default ports.
func DynamicApplications() []string {
	return []string{"junos:DNS", "junos:HTTP", "junos:NTP", "junos:QUIC", "junos:SSH", "junos:SSL", "junos:UNKNOWN"}
}

func build() *Node {
	securityZone := inst("security-zone", "zone", "zones", "security zone",
		alias(inst("interfaces", "interface", "interfaces", "zone interfaces"), "interface"),
		leaf("screen", "profile", "screens", "security screen profile"),
		kw("host-inbound-traffic", "host inbound traffic",
			trailingLeaf("system-services", "service...", "", "system services", "all", "ssh", "telnet", "ping", "snmp", "netconf", "https", "http", "dns", "ntp", "dhcp", "traceroute"),
			trailingLeaf("protocols", "protocol...", "", "protocols", "all", "tcp", "udp", "icmp", "icmpv6", "esp", "gre", "ospf", "bgp"),
		),
		kw("protection", "DoS and spoofing protection",
			leaf("max-sessions", "sessions", "", "per-zone session limit"),
			leaf("session-rate", "sessions/s", "", "new sessions per second"),
			leaf("session-burst", "sessions", "", "session burst"),
			leaf("packet-rate", "packets/s", "", "new-flow packets per second"),
			leaf("packet-burst", "packets", "", "packet burst"),
			flag("anti-spoof", "source spoofing protection"),
			leaf("allowed-source", "address", "", "allowed source address or address book"),
		),
	)

	matchNode := func(desc string) *Node {
		return kw("match", desc,
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "esp", "any"),
			alias(leaf("destination-port", "port", "", "destination port"), "port"),
			leaf("application", "application", "policy-applications", "application name, any for every protocol and port, or junos-defaults for the default ports of the dynamic applications"),
			leaf("application-set", "application-set", "application-sets", "application set"),
			leaf("dynamic-application", "application", "dynamic-applications", "application the flow is identified as, any or none"),
			alias(leaf("source-address", "address", "addresses", "source address or address book"), "source"),
			alias(leaf("source-address-book", "book", "address-books", "source address book"), "source-book"),
			alias(leaf("destination-address", "address", "addresses", "destination address or address book"), "destination"),
			alias(leaf("destination-address-book", "book", "address-books", "destination address book"), "destination-book"),
		)
	}

	policy := inst("policy", "policy", "policies", "policy name",
		matchNode("match criteria"),
		kw("then", "policy action",
			flag("permit", "permit matching traffic"),
			flag("deny", "deny matching traffic"),
			flag("inspect", "synchronous inline inspection"),
			kw("log", "session logging",
				flag("session-init", "log session start"),
				flag("session-close", "log session close"),
			),
		),
		trailingLeaf("description", "text", "", "policy description"),
		leaf("scheduler-name", "schedule", "schedules", "schedule name"),
	)

	policyPair := inst("to-zone", "zone", "zones", "destination zone",
		policy,
	)
	policyFrom := inst("from-zone", "zone", "zones", "source zone", policyPair)

	policies := kw("policies", "security policies", policyFrom)

	globalAddress := inst("address", "name", "address-names", "named address",
		leaf("address", "ip-or-cidr", "", "IP address or CIDR"),
		leaf("dns-name", "fqdn", "", "DNS name"),
		value("", ""),
	)
	globalAddressSet := inst("address-set", "name", "address-sets", "address set",
		trailingLeaf("address", "member", "addresses", "address set member"),
	)
	globalBook := kw("global", "global address book", globalAddress, globalAddressSet)
	legacyBook := value("address-books", "address book",
		leaf("address", "ip-or-cidr", "", "IP address or CIDR"),
	)
	addressBook := kw("address-book", "address books", globalBook, legacyBook)

	daily := kw("daily", "daily schedule",
		leaf("start-time", "HH:MM", "", "start time"),
		leaf("end-time", "HH:MM", "", "end time"),
		trailingLeaf("days", "day...", "", "active days"),
	)
	schedules := inst("schedules", "name", "schedules", "schedule",
		daily,
		leaf("start-time", "HH:MM", "", "start time"),
		leaf("end-time", "HH:MM", "", "end time"),
		trailingLeaf("days", "day...", "", "active days"),
	)

	natMatchChildren := func() []*Node {
		return []*Node{
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "esp", "any"),
			alias(leaf("destination-port", "port", "", "destination port"), "port"),
			leaf("application", "application", "match-applications", "application name, or any for every protocol and port"),
			leaf("application-set", "application-set", "application-sets", "application set"),
			alias(leaf("source-address", "address", "addresses", "source address or address book"), "source"),
			alias(leaf("source-address-book", "book", "address-books", "source address book"), "source-book"),
			alias(leaf("destination-address", "address", "addresses", "destination address or address book"), "destination"),
			alias(leaf("destination-address-book", "book", "address-books", "destination address book"), "destination-book"),
		}
	}
	legacyNATChildren := func() []*Node {
		return []*Node{
			kw("match", "NAT match criteria"),
			alias(leaf("from-zone", "zone", "zones", "source zone"), "from"),
			alias(leaf("to-zone", "zone", "zones", "destination zone"), "to"),
			leaf("internal-zone", "zone", "zones", "internal zone"),
			leaf("external-zone", "zone", "zones", "external zone"),
			leaf("internal-address", "ip", "", "internal address"),
			leaf("external-address", "ip", "", "external address"),
			alias(leaf("source-address", "address", "addresses", "source address or address book"), "source"),
			alias(leaf("source-address-book", "book", "address-books", "source address book"), "source-book"),
			alias(leaf("destination-address", "address", "addresses", "destination address or address book"), "destination"),
			alias(leaf("destination-address-book", "book", "address-books", "destination address book"), "destination-book"),
			leaf("application", "application", "match-applications", "application name, or any for every protocol and port"),
			leaf("application-set", "application-set", "application-sets", "application set"),
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "esp", "any"),
			alias(leaf("destination-port", "port", "", "destination port"), "port"),
			leaf("port-range", "start-end", "", "port range"),
			leaf("translate-port", "port", "", "translated port"),
			kw("translate", "translation",
				leaf("source", "ip", "", "translated source address"),
				leaf("source-pool", "pool", "nat-pools", "translated source pool"),
				leaf("destination", "ip", "", "translated destination address"),
			),
		}
	}
	natRule := func(kind string) *Node {
		return inst(kind, "name", "", kind+" NAT rule", legacyNATChildren()...)
	}
	natRuleSetNode := func(kind string) *Node {
		var thenChildren []*Node
		switch kind {
		case "source":
			thenChildren = []*Node{
				kw("source-nat", "source NAT",
					leaf("pool", "pool", "nat-pools", "source NAT pool"),
					leaf("address", "ip", "", "source address"),
					alias(leaf("source", "ip", "", "source address"), "to"),
					flag("interface", "address of the output interface"),
				),
				kw("translate", "translation",
					leaf("source", "ip", "", "translated source address"),
					leaf("source-pool", "pool", "nat-pools", "translated source pool"),
				),
				leaf("port-range", "start-end", "", "source port range"),
			}
		case "destination":
			thenChildren = []*Node{
				kw("destination-nat", "destination NAT",
					leaf("pool", "pool", "nat-pools", "destination NAT pool"),
					alias(leaf("address", "ip", "", "destination address"), "destination", "to"),
					leaf("port", "port", "", "destination port"),
				),
				kw("translate", "translation",
					leaf("destination", "ip", "", "translated destination address"),
				),
				leaf("port", "port", "", "destination port"),
			}
		case "static":
			thenChildren = []*Node{
				kw("static-nat", "static NAT",
					alias(leaf("prefix", "ip", "", "internal address"), "address", "to", "inet"),
				),
			}
		}
		rule := inst("rule", "name", "", "NAT rule",
			kw("match", "NAT match criteria", natMatchChildren()...),
			kw("then", "NAT action", thenChildren...),
		)
		return inst("rule-set", "name", "nat-rule-sets", "NAT rule-set",
			kw("from", "from zone", leaf("zone", "zone", "zones", "from zone")),
			leaf("from-zone", "zone", "zones", "from zone"),
			kw("to", "to zone", leaf("zone", "zone", "zones", "to zone")),
			leaf("to-zone", "zone", "zones", "to zone"),
			rule,
		)
	}
	natPool := inst("pool", "name", "nat-pools", "NAT pool",
		leaf("address", "ip", "", "pool address"),
		leaf("port-range", "start-end", "", "pool port range"),
	)
	nat := kw("nat", "NAT rules",
		natPool,
		natRule("snat"), natRule("dnat"), natRule("twice"), natRule("hairpin"),
		kw("static", "static NAT",
			natRuleSetNode("static"),
			value("", "", legacyNATChildren()...),
		),
		kw("source", "source NAT",
			inst("pool", "name", "nat-pools", "source NAT pool",
				leaf("address", "ip", "", "pool address"),
				leaf("port-range", "start-end", "", "pool port range"),
			),
			natRuleSetNode("source"),
		),
		kw("destination", "destination NAT",
			inst("pool", "name", "nat-pools", "destination NAT pool",
				leaf("address", "ip", "", "pool address"),
				leaf("port-range", "start-end", "", "pool port range"),
			),
			natRuleSetNode("destination"),
		),
	)

	ikeProposal := inst("proposal", "name", "ike-proposals", "IKE proposal",
		leaf("encryption-algorithm", "algorithm", "", "IKE encryption algorithm", "aes-256-cbc", "aes-192-cbc", "aes-128-cbc", "aes-256-gcm", "aes-128-gcm"),
		alias(leaf("hash-algorithm", "algorithm", "", "IKE integrity/hash algorithm", "sha-256", "sha-384", "sha-512", "sha-1"), "integrity-algorithm"),
		leaf("dh-group", "group", "", "Diffie-Hellman group", "group14", "group15", "group16", "group19", "group20", "group21", "group2", "group5"),
		alias(leaf("lifetime-seconds", "seconds", "", "IKE SA lifetime"), "lifetime"),
	)
	ikePolicy := inst("policy", "name", "ike-policies", "IKE policy",
		alias(leaf("proposals", "name", "ike-proposals", "IKE proposal"), "proposal"),
		alias(kw("pre-shared-key", "PSK authentication",
			leaf("ascii-text", "key", "", "PSK value"),
			value("", "PSK value"),
		), "psk"),
		alias(leaf("auth-method", "method", "", "psk or rsa-sig", "psk", "rsa-sig"), "authentication", "auth"),
		alias(leaf("certificate", "file", "", "peer certificate file"), "cert-file", "peer-cert"),
	)
	ikeGateway := inst("gateway", "name", "ike-gateways", "IKE gateway",
		alias(leaf("ike-policy", "name", "ike-policies", "IKE policy"), "policy"),
		leaf("local-address", "ip", "", "local WAN endpoint"),
		alias(leaf("remote-address", "ip", "", "remote WAN endpoint"), "address"),
		alias(leaf("local-interface", "interface", "interfaces", "local VPP interface"), "interface"),
		alias(leaf("local-id", "id", "", "local IKE identity"), "local-identity"),
		alias(leaf("remote-id", "id", "", "remote IKE identity"), "remote-identity"),
		alias(leaf("nat-traversal", "true|false", "", "NAT traversal", "true", "false"), "nat-t"),
		alias(flag("disable-natt", "disable NAT traversal"), "no-nat-t"),
		alias(flag("udp-encapsulation", "ESP over UDP"), "udp-encap"),
		flag("initiator", "initiate IKEv2"),
	)
	ikeRemoteAccess := inst("remote-access", "name", "", "IKEv2 remote-access client",
		alias(leaf("gateway", "name", "ike-gateways", "IKE gateway"), "ike-gateway"),
		alias(leaf("ipsec-policy", "name", "ipsec-policies", "IPsec policy"), "policy"),
		leaf("remote-address", "ip", "", "client public endpoint"),
		leaf("client-id", "id", "", "client IKE identity"),
		leaf("client-address", "cidr", "", "client inner address/subnet"),
		leaf("local-subnet", "cidr", "", "protected local subnet"),
		leaf("zone", "zone", "zones", "remote-access tunnel zone"),
		alias(leaf("pre-shared-key", "key", "", "per-client PSK override"), "psk"),
		flag("revoked", "revoke client credentials"),
		flag("disabled", "disable client"),
	)
	ike := kw("ike", "IKE proposals, policies, gateways and remote-access clients",
		ikeProposal,
		ikePolicy,
		ikeGateway,
		ikeRemoteAccess,
	)
	ipsecProposal := inst("proposal", "name", "ipsec-proposals", "IPsec proposal",
		leaf("protocol", "protocol", "", "IPsec protocol", "esp"),
		leaf("encryption-algorithm", "algorithm", "", "ESP encryption algorithm", "aes-256-cbc", "aes-192-cbc", "aes-128-cbc", "aes-256-gcm", "aes-128-gcm"),
		alias(leaf("authentication-algorithm", "algorithm", "", "ESP integrity algorithm", "sha-256", "sha-384", "sha-512", "sha-1", "none"), "integrity-algorithm"),
		alias(leaf("lifetime-seconds", "seconds", "", "IPsec SA lifetime"), "lifetime"),
	)
	ipsecPolicy := inst("policy", "name", "ipsec-policies", "IPsec policy",
		alias(leaf("proposals", "name", "ipsec-proposals", "IPsec proposal"), "proposal"),
		kw("perfect-forward-secrecy", "perfect forward secrecy",
			leaf("keys", "group", "", "PFS group", "group14", "group15", "group16", "group19", "group20", "group21", "group2", "group5"),
		),
	)
	ipsecVPN := inst("vpn", "name", "ipsec-vpns", "IPsec VPN",
		alias(leaf("bind-interface", "interface", "interfaces", "tunnel interface (for example st0.0)"), "interface"),
		kw("ike", "IKE binding",
			leaf("gateway", "name", "ike-gateways", "IKE gateway"),
			alias(leaf("ipsec-policy", "name", "ipsec-policies", "IPsec policy"), "policy"),
		),
		alias(leaf("gateway", "name", "ike-gateways", "IKE gateway"), "ike-gateway"),
		alias(leaf("ipsec-policy", "name", "ipsec-policies", "IPsec policy"), "policy"),
		leaf("zone", "zone", "zones", "tunnel zone"),
		kw("traffic-selector", "traffic selector",
			leaf("local", "cidr", "", "local selector"),
			leaf("remote", "cidr", "", "remote selector"),
		),
		leaf("protocol", "protocol", "", "protocol", "any", "tcp", "udp", "icmp"),
		leaf("port-range", "start-end", "", "port range"),
		flag("initiate", "initiate IKEv2"),
	)
	ipsecProfile := inst("profile", "name", "ipsec-profiles", "IPsec profile",
		leaf("zone", "zone", "zones", "zone"),
		alias(leaf("interface", "interface", "interfaces", "VPP interface"), "source-interface"),
		leaf("local-address", "ip", "", "local WAN endpoint"),
		leaf("remote-address", "ip", "", "remote WAN endpoint"),
		alias(leaf("local-subnet", "cidr", "", "local traffic selector"), "local-traffic-selector"),
		alias(leaf("remote-subnet", "cidr", "", "remote traffic selector"), "remote-traffic-selector"),
		alias(leaf("pre-shared-key", "key", "", "PSK authentication"), "psk"),
		alias(leaf("auth-method", "method", "", "psk or rsa-sig", "psk", "rsa-sig"), "authentication", "auth"),
		alias(leaf("certificate", "file", "", "peer certificate file"), "cert-file", "peer-cert"),
		alias(leaf("local-key", "file", "", "local private key file"), "local-cert"),
		flag("initiator", "initiate IKEv2"),
		alias(flag("udp-encap", "ESP over UDP"), "encap-udp"),
		alias(flag("disable-natt", "disable NAT traversal"), "no-nat-t"),
		alias(leaf("nat-traversal", "true|false", "", "ESP over UDP", "true", "false"), "nat-t"),
		leaf("local-id", "id", "", "local IKE identity"),
		leaf("remote-id", "id", "", "remote IKE identity"),
		leaf("protocol", "protocol", "", "protocol", "any", "tcp", "udp", "icmp"),
		leaf("port-range", "start-end", "", "port range"),
	)
	ipsec := kw("ipsec", "IPsec profiles and proposal/policy/vpn hierarchy",
		leaf("local-key", "file", "", "local certificate private key"),
		ipsecProfile,
		ipsecProposal,
		ipsecPolicy,
		ipsecVPN,
	)

	nat64 := kw("nat64", "stateful NAT64 and DNS64 prefix",
		leaf("prefix", "ipv6-prefix", "", "NAT64/DNS64 IPv6 prefix"),
		leaf("pool", "ipv4-range", "", "NAT64 IPv4 pool address or range"),
		leaf("inside-interface", "interface", "interfaces", "IPv6 inside interface"),
		leaf("outside-interface", "interface", "interfaces", "IPv4 outside interface"),
		inst("static-bib", "name", "", "static NAT64 binding",
			leaf("ipv6", "address", "", "inside IPv6 address"),
			leaf("ipv6-port", "port", "", "inside port"),
			leaf("ipv4", "address", "", "outside IPv4 address"),
			leaf("ipv4-port", "port", "", "outside port"),
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp"),
		),
		flag("dns64", "enable DNS64 prefix convention"),
	)
	nptv6 := kw("nptv6", "NPTv6 prefix translation",
		inst("binding", "name", "", "NPTv6 binding",
			leaf("interface", "interface", "interfaces", "interface"),
			leaf("internal", "ipv6-prefix", "", "internal IPv6 prefix"),
			leaf("external", "ipv6-prefix", "", "external IPv6 prefix"),
		),
	)
	cgnat := kw("cgnat", "deterministic CGNAT port blocks",
		inst("rule", "name", "", "CGNAT rule",
			leaf("inside-prefix", "ipv4-cidr", "", "inside IPv4 prefix"),
			leaf("outside-pool", "ipv4-range", "", "outside IPv4 address or range"),
			leaf("block-size", "ports", "", "ports per inside host block"),
			leaf("from-zone", "zone", "zones", "source zone"),
			leaf("to-zone", "zone", "zones", "destination zone"),
		),
	)
	wgPeer := inst("peer", "name", "", "WireGuard peer",
		leaf("public-key", "key", "", "peer public key"),
		leaf("endpoint", "ipv4", "", "peer endpoint IPv4 address"),
		alias(leaf("port", "port", "", "peer UDP port"), "dst-port"),
		leaf("allowed-ip", "cidr", "", "allowed inner IPv4 prefix"),
		alias(leaf("preshared-key", "key", "", "optional preshared key"), "psk"),
		alias(leaf("keepalive", "seconds", "", "persistent keepalive"), "persistent-keepalive"),
		flag("revoked", "revoke peer credentials"),
		flag("disabled", "disable peer"),
	)
	wireGuard := kw("wireguard", "WireGuard interfaces and peers",
		inst("interface", "name", "", "WireGuard interface",
			leaf("listen-port", "port", "", "UDP listen port"),
			leaf("private-key", "key", "", "interface private key"),
			leaf("source-address", "ipv4", "", "outer source IPv4 address"),
			leaf("address", "cidr", "", "inner IPv4 address/prefix"),
			leaf("zone", "zone", "zones", "interface zone"),
			leaf("mtu", "mtu", "", "interface MTU"),
			flag("disabled", "disable interface"),
			wgPeer,
		),
		inst("peer", "interface", "wireguard-interfaces", "WireGuard peer",
			value("", "peer name",
				leaf("public-key", "key", "", "peer public key"),
				leaf("endpoint", "ipv4", "", "peer endpoint IPv4 address"),
				alias(leaf("port", "port", "", "peer UDP port"), "dst-port"),
				leaf("allowed-ip", "cidr", "", "allowed inner IPv4 prefix"),
				alias(leaf("preshared-key", "key", "", "optional preshared key"), "psk"),
				alias(leaf("keepalive", "seconds", "", "persistent keepalive"), "persistent-keepalive"),
				flag("revoked", "revoke peer credentials"),
				flag("disabled", "disable peer"),
			),
		),
	)

	flow := kw("flow", "flow settings",
		leaf("session-limit", "sessions", "", "session table limit"),
		kw("traceoptions", "flow trace options",
			leaf("file", "path", "", "trace output file"),
			leaf("match", "regex", "", "trace match filter"),
			leaf("records", "n", "", "maximum trace records"),
			leaf("duration", "seconds", "", "maximum trace duration"),
			leaf("max-size", "bytes", "", "maximum output size"),
		),
		kw("timeout", "session timeouts",
			leaf("tcp-established", "seconds", "", "TCP established timeout"),
			leaf("tcp-unreplied", "seconds", "", "TCP unreplied timeout"),
			leaf("udp", "seconds", "", "UDP timeout"),
			leaf("icmp", "seconds", "", "ICMP timeout"),
		),
	)

	threatFeed := inst("threat-feed", "name", "threat-feeds", "threat intelligence feed",
		alias(leaf("url", "url", "", "feed URL or path"), "source"),
		alias(leaf("interval", "seconds", "", "refresh interval seconds"), "refresh-interval"),
	)

	regressionTest := inst("regression-test", "name", "regression-tests", "policy regression test",
		leaf("from-zone", "zone", "zones", "source zone"),
		leaf("to-zone", "zone", "zones", "destination zone"),
		leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "esp", "any"),
		leaf("source", "ip", "", "source address"),
		leaf("destination", "ip", "", "destination address"),
		leaf("destination-port", "port", "", "destination port"),
		leaf("dynamic-application", "application", "", "application the flow is identified as", DynamicApplications()...),
		leaf("expect", "action", "", "expected action", "permit", "deny"),
		trailingLeaf("description", "text", "", "description"),
	)

	screenNode := kw("screen", "security screens",
		inst("ids-option", "name", "screens", "screen profile",
			kw("tcp", "TCP screen",
				kw("syn-flood", "SYN flood protection",
					leaf("attack-threshold", "n", "", "attack threshold"),
					leaf("source-threshold", "n", "", "source threshold"),
					leaf("destination-threshold", "n", "", "destination threshold"),
					leaf("timeout", "seconds", "", "timeout"),
				),
				flag("land", "TCP land attack"),
				flag("winnuke", "TCP WinNuke attack"),
				flag("tcp-sync", "TCP SYN/FIN attack"),
			),
			kw("icmp", "ICMP screen",
				flag("ping-of-death", "ping of death"),
				kw("ip-sweep", "ICMP IP sweep", leaf("threshold", "n", "", "sweep threshold")),
				flag("fragment", "ICMP fragment"),
				flag("large", "large ICMP"),
			),
			kw("udp", "UDP screen",
				kw("flood", "UDP flood", leaf("threshold", "n", "", "flood threshold")),
			),
			kw("ip", "IP screen",
				flag("source-route-option", "IP source route option"),
				flag("tear-drop", "IP tear drop"),
				flag("unknown-protocol", "IP unknown protocol"),
				flag("spoofing", "IP spoofing"),
			),
		),
	)

	pki := kw("pki", "PKI certificates and CRLs",
		inst("ca", "name", "", "trusted CA bundle",
			leaf("certificate", "file", "", "CA certificate PEM file"),
			leaf("crl", "file", "", "CRL file"),
			leaf("warn-days", "days", "", "expiration warning days"),
		),
		inst("local", "name", "", "local certificate",
			leaf("certificate", "file", "", "certificate PEM file"),
			leaf("private-key", "file", "", "private key PEM file"),
			leaf("ca", "name", "", "trusted CA bundle"),
			leaf("crl", "file", "", "CRL file"),
			leaf("warn-days", "days", "", "expiration warning days"),
			leaf("service", "service", "", "bound service", "web", "rest", "vpn", "management", "auth"),
		),
	)

	security := kw("security", "security hierarchy",
		kw("zones", "security zones", securityZone),
		policies,
		regressionTest,
		addressBook,
		schedules,
		nat,
		ike,
		ipsec,
		wireGuard,
		nat64,
		nptv6,
		cgnat,
		flow,
		threatFeed,
		screenNode,
		pki,
	)

	application := inst("application", "name", "applications", "application definition",
		inst("term", "term", "", "application term",
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "any"),
			alias(leaf("destination-port", "port", "", "destination port"), "port"),
		),
		leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "any"),
		alias(leaf("destination-port", "port", "", "destination port"), "port"),
	)
	applicationSet := inst("application-set", "name", "application-sets", "application set",
		leaf("application", "application", "applications", "member application"),
	)
	applications := kw("applications", "application definitions", application, applicationSet)

	ifaceNode := value("interfaces", "interface",
		leaf("zone", "zone", "zones", "zone assignment"),
		leaf("vrf", "name", "vrfs", "VRF assignment"),
		leaf("mtu", "mtu", "", "interface MTU"),
		trailingLeaf("description", "text", "", "interface description"),
		leaf("host-interface", "linux-if", "", "Linux host interface mapping"),
		inst("unit", "unit", "", "logical unit",
			leaf("vlan-id", "id", "", "VLAN ID"),
			func() *Node {
				f := inst("family", "family", "", "address family",
					leaf("address", "cidr", "", "IP address"),
				)
				f.Values = []string{"inet", "inet6"}
				f.ValueDesc = "inet|inet6"
				return f
			}(),
			leaf("zone", "zone", "zones", "zone assignment"),
			leaf("vrf", "name", "vrfs", "VRF assignment"),
		),
		inst("vlan", "id", "", "VLAN subinterface",
			leaf("unit", "name", "", "subinterface name"),
			leaf("zone", "zone", "zones", "zone assignment"),
		),
		kw("lacp", "LACP bond",
			leaf("mode", "mode", "", "LACP mode", "active", "passive", "on"),
			trailingLeaf("members", "iface...", "", "bond members"),
			leaf("zone", "zone", "zones", "zone assignment"),
			leaf("vrf", "name", "vrfs", "VRF assignment"),
		),
		kw("ether-options", "Ethernet options",
			kw("802.3ad", "802.3ad aggregate", leaf("ae", "aggregate interface", "interfaces", "aggregate interface")),
		),
		kw("aggregated-ether-options", "Aggregated Ethernet options",
			leaf("lacp", "mode", "", "LACP mode", "active", "passive", "on"),
		),
		kw("tunnel", "tunnel options",
			alias(leaf("source", "ip", "", "tunnel source address"), "source-address"),
			alias(leaf("destination", "ip", "", "tunnel destination address"), "destination-address"),
			alias(leaf("protocol", "protocol", "", "tunnel protocol", "ipip"), "mode"),
		),
		leaf("mode", "mode", "", "LACP mode", "active", "passive", "on"),
		trailingLeaf("members", "iface...", "", "bond members"),
	)
	interfaces := kw("interfaces", "VLAN, LACP, VRF interface settings", ifaceNode)

	vrf := kw("vrf", "VRF table",
		value("vrfs", "VRF",
			leaf("table", "id", "", "VRF table ID"),
		),
	)

	bgpNeighborNode := func() *Node {
		return inst("neighbor", "ip", "bgp-neighbors", "BGP neighbor",
			leaf("peer-as", "asn", "", "peer AS number"),
			leaf("remote-as", "asn", "", "remote AS number"),
			leaf("description", "text", "", "neighbor description"),
			leaf("local-address", "ip", "", "local address"),
			alias(leaf("update-source", "interface", "interfaces", "update-source interface"), "source"),
			flag("bfd", "enable BFD"),
			leaf("route-map-in", "name", "", "inbound route map"),
			leaf("route-map-out", "name", "", "outbound route map"),
		)
	}
	bgpNetworkNode := func() *Node {
		return inst("network", "prefix", "", "BGP network",
			leaf("route-map", "name", "", "route map"),
		)
	}
	ospfNode := func(name, desc string) *Node {
		return kw(name, desc,
			leaf("router-id", "ipv4", "", "OSPF router ID"),
			inst("area", "area", "", "OSPF area",
				inst("interface", "interface", "interfaces", "OSPF interface",
					flag("passive", "passive interface"),
					flag("bfd", "enable BFD"),
					leaf("metric", "cost", "", "interface metric"),
					leaf("cost", "cost", "", "interface cost"),
					leaf("priority", "priority", "", "router priority"),
				),
			),
		)
	}
	routingOptions := kw("routing-options", "routing options",
		leaf("autonomous-system", "asn", "", "local AS number"),
		leaf("router-id", "ipv4", "", "router ID"),
		staticRoutes(),
		inst("wan-link", "name", "", "multi-WAN uplink",
			leaf("interface", "interface", "interfaces", "WAN interface"),
			leaf("gateway", "ip", "", "WAN gateway"),
			alias(leaf("next-hop", "ip", "", "WAN gateway"), "next-hop"),
			leaf("probe", "ip", "", "health probe target"),
			leaf("interval", "seconds", "", "probe interval"),
			leaf("timeout", "seconds", "", "probe timeout"),
			leaf("failure-threshold", "count", "", "failures before down"),
			leaf("success-threshold", "count", "", "successes before up"),
			leaf("priority", "value", "", "WAN preference (lower is preferred)"),
			leaf("table", "id", "", "VPP FIB table ID"),
			flag("disabled", "administratively disable WAN link"),
		),
		inst("policy-based-route", "name", "", "policy-based route",
			leaf("from-zone", "zone", "zones", "source zone"),
			leaf("source-address", "address", "addresses", "source address or address book"),
			leaf("destination-address", "address", "addresses", "destination address or address book"),
			leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "any"),
			leaf("destination-port", "port", "", "destination port"),
			kw("then", "action",
				leaf("wan-link", "name", "wan-links", "outbound WAN link"),
			),
			flag("disabled", "administratively disable policy-based route"),
		),
	)
	protocols := kw("protocols", "routing protocols",
		kw("bgp", "BGP",
			leaf("router-id", "ipv4", "", "BGP router ID"),
			inst("group", "name", "", "BGP group",
				leaf("type", "internal|external", "", "group type", "internal", "external"),
				leaf("import", "policy", "", "import policy"),
				leaf("export", "policy", "", "export policy"),
				bgpNeighborNode(),
				bgpNetworkNode(),
			),
			bgpNeighborNode(),
			bgpNetworkNode(),
		),
		ospfNode("ospf", "OSPF"),
		ospfNode("ospf3", "OSPFv3"),
		kw("bfd", "BFD",
			boolLeaf("enabled", "enable BFD"),
			leaf("min-rx", "ms", "", "minimum receive interval"),
			leaf("min-tx", "ms", "", "minimum transmit interval"),
			leaf("multiplier", "count", "", "detection multiplier"),
			inst("profile", "name", "", "BFD profile",
				leaf("receive-interval", "ms", "", "receive interval"),
				leaf("transmit-interval", "ms", "", "transmit interval"),
				leaf("detect-multiplier", "count", "", "detect multiplier"),
			),
		),
	)
	policyOptions := kw("policy-options", "routing policies",
		inst("prefix-list", "name", "prefix-lists", "prefix list",
			value("", ""),
		),
		inst("policy-statement", "name", "policy-statements", "policy statement",
			inst("term", "term", "", "policy term",
				kw("from", "match conditions",
					leaf("prefix-list", "name", "prefix-lists", "prefix list"),
					leaf("protocol", "protocol", "", "protocol", "bgp", "ospf", "ospf3", "static", "connected", "direct", "kernel", "rip"),
					leaf("neighbor", "ip", "", "neighbor address"),
					leaf("validation-state", "state", "", "validation state", "valid", "invalid", "unknown"),
					trailingLeaf("as-path", "regex", "", "AS path pattern"),
				),
				kw("then", "actions",
					flag("accept", "accept route"),
					flag("reject", "reject route"),
					leaf("local-preference", "value", "", "BGP local preference"),
					trailingLeaf("community", "community", "", "BGP community"),
				),
			),
		),
	)
	routingInstances := kw("routing-instances", "routing instances",
		value("vrfs", "routing instance",
			leaf("instance-type", "vrf", "", "instance type", "vrf"),
			leaf("route-distinguisher", "rd", "", "route distinguisher"),
			kw("vrf-target", "VRF target",
				leaf("import", "target", "", "import target"),
				leaf("export", "target", "", "export target"),
				value("", ""),
			),
			leaf("vrf-import", "policy", "", "VRF import policy"),
			leaf("vrf-export", "policy", "", "VRF export policy"),
			leaf("interface", "interface", "interfaces", "routing-instance interface"),
			leaf("table", "id", "", "VPP FIB table ID"),
			kw("routing-options", "routing options of the instance",
				staticRoutes(),
			),
		),
	)

	telemetry := kw("telemetry", "IPFIX/Syslog export settings",
		kw("ipfix", "IPFIX collector",
			alias(leaf("collector", "host", "", "collector host"), "host"),
			leaf("port", "port", "", "collector port"),
			leaf("protocol", "protocol", "", "udp or tcp", "udp", "tcp"),
			leaf("source-id", "id", "", "IPFIX source ID"),
			leaf("interval", "seconds", "", "export interval"),
		),
		kw("syslog", "Syslog receiver",
			alias(leaf("host", "host", "", "syslog host"), "server"),
			leaf("port", "port", "", "syslog port"),
			leaf("protocol", "protocol", "", "udp or tcp", "udp", "tcp"),
			leaf("facility", "facility", "", "syslog facility", "kern", "user", "mail", "daemon", "auth", "syslog", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"),
		),
	)

	routing := kw("routing", "FRR/BGP/OSPF/BFD routing",
		kw("frr", "FRR process settings",
			boolLeaf("enabled", "enable FRR integration"),
			leaf("config-file", "path", "", "FRR config file"),
			leaf("reload-command", "path", "", "FRR reload command"),
			boolLeaf("sync-routes", "synchronize learned routes"),
		),
		kw("bgp", "BGP",
			leaf("local-as", "asn", "", "local AS number"),
			leaf("router-id", "ipv4", "", "BGP router ID"),
			inst("neighbor", "ip", "bgp-neighbors", "BGP neighbor",
				leaf("remote-as", "asn", "", "remote AS number"),
				leaf("description", "text", "", "neighbor description"),
				leaf("password", "password", "", "neighbor password"),
				leaf("update-source", "interface", "interfaces", "update-source interface"),
				flag("bfd", "enable BFD"),
				leaf("route-map-in", "name", "", "inbound route map"),
				leaf("route-map-out", "name", "", "outbound route map"),
			),
			inst("network", "prefix", "", "advertised network",
				leaf("route-map", "name", "", "route map"),
			),
		),
		kw("ospf", "OSPF",
			leaf("router-id", "ipv4", "", "OSPF router ID"),
			inst("interface", "interface", "interfaces", "OSPF interface",
				leaf("area", "area", "", "OSPF area"),
				flag("passive", "passive interface"),
				flag("bfd", "enable BFD"),
				leaf("cost", "cost", "", "interface cost"),
			),
		),
		kw("bfd", "BFD",
			boolLeaf("enabled", "enable BFD"),
			leaf("min-rx", "ms", "", "minimum receive interval"),
			leaf("min-tx", "ms", "", "minimum transmit interval"),
			leaf("multiplier", "count", "", "detection multiplier"),
			trailingLeaf("timers", "min-rx min-tx multiplier", "", "BFD timers"),
		),
	)

	suricata := kw("suricata", "Suricata settings",
		boolLeaf("enabled", "enable Suricata"),
		leaf("eve-log", "path", "", "EVE JSON log path"),
		boolLeaf("block-alerts", "block alerts"),
		leaf("block-timeout", "seconds", "", "block timeout"),
		leaf("mode", "mode", "", "ids, ips or inline", "ids", "ips", "inline"),
		alias(leaf("failure-policy", "policy", "", "pass or drop", "pass", "drop"), "fail-policy"),
		leaf("inspection-timeout", "ms", "", "synchronous verdict timeout"),
		leaf("verdict-socket", "path", "", "synchronous verdict socket path"),
		leaf("verdict-command", "path", "", "external synchronous verdict command"),
	)

	management := kw("management", "management access settings",
		leaf("allowed-source", "ip-or-cidr", "", "allowed management source"),
	)

	rbac := kw("rbac", "role-based access control",
		boolLeaf("enabled", "enable RBAC"),
		leaf("default-role", "role", "", "default role", "read-only", "operator", "admin"),
		inst("user", "name", "users", "user role",
			leaf("role", "role", "", "role", "read-only", "operator", "admin"),
		),
	)
	authServerNode := func(name, desc string) *Node {
		return kw(name, desc,
			inst("server", "host", "", "authentication server",
				leaf("port", "port", "", "server port"),
				leaf("secret", "secret", "", "shared secret"),
				leaf("timeout", "seconds", "", "timeout"),
			),
			leaf("user-role", "user", "", "external user"),
			leaf("group-role", "group", "", "external group"),
			leaf("role", "role", "", "RBAC role", "read-only", "operator", "admin"),
		)
	}
	auth := kw("auth", "external and API authentication",
		authServerNode("radius", "RADIUS authentication"),
		authServerNode("tacacs", "TACACS+ authentication"),
		kw("oidc", "OpenID Connect",
			inst("provider", "name", "", "OIDC provider",
				leaf("issuer", "url", "", "issuer URL"),
				leaf("client-id", "id", "", "client ID"),
				leaf("client-secret", "secret", "", "client secret"),
				leaf("jwks-url", "url", "", "JWKS URL"),
				leaf("username-claim", "claim", "", "username claim"),
				leaf("groups-claim", "claim", "", "groups claim"),
				leaf("user-role", "user", "", "external user"),
				leaf("group-role", "group", "", "external group"),
				leaf("role", "role", "", "RBAC role", "read-only", "operator", "admin"),
			),
		),
		kw("mtls", "mTLS client certificates",
			leaf("ca", "file", "", "client CA file"),
			leaf("crl", "file", "", "certificate revocation list"),
			leaf("user-role", "user", "", "certificate user"),
			leaf("group-role", "group", "", "certificate group"),
			leaf("role", "role", "", "RBAC role", "read-only", "operator", "admin"),
		),
		inst("api-token", "name", "", "scoped API token",
			leaf("token", "secret", "", "bearer token"),
			leaf("role", "role", "", "RBAC role", "read-only", "operator", "admin"),
			leaf("scope", "scope", "", "token scope", "read", "configure", "commit", "restore", "*"),
			leaf("expires-at", "timestamp", "", "expiry RFC3339"),
			flag("revoked", "revoke token"),
		),
	)
	snmp := kw("snmp", "SNMPv3 agent",
		boolLeaf("enabled", "enable SNMP agent"),
		leaf("listen", "addr", "", "listen address"),
		leaf("engine-id", "hex", "", "SNMP engine ID"),
		kw("v3", "SNMPv3 USM users",
			inst("user", "name", "", "SNMPv3 user",
				leaf("auth-protocol", "protocol", "", "auth protocol", "SHA", "SHA-256", "NONE"),
				leaf("auth-password", "secret", "", "auth password"),
				leaf("priv-protocol", "protocol", "", "privacy protocol", "AES", "NONE"),
				leaf("priv-password", "secret", "", "privacy password"),
				leaf("security-level", "level", "", "security level", "noAuthNoPriv", "authNoPriv", "authPriv"),
			),
		),
	)
	services := kw("services", "network services",
		kw("dhcp", "DHCPv4 service",
			inst("server", "name", "", "DHCPv4 server",
				leaf("interface", "iface", "interfaces", "server interface"),
				leaf("pool", "start-end", "", "address pool range"),
				leaf("gateway", "ip", "", "default gateway"),
				leaf("dns", "ip", "", "DNS server"),
				leaf("netmask", "ip", "", "subnet mask"),
				leaf("lease-time", "seconds", "", "lease time"),
				leaf("server-id", "ip", "", "server identifier"),
			),
			inst("relay", "name", "", "DHCPv4 relay",
				leaf("interface", "iface", "interfaces", "relay interface"),
				leaf("server", "ip", "", "DHCP server address"),
				leaf("address", "ip", "", "relay agent address"),
				boolLeaf("option82", "insert relay agent option 82"),
			),
			inst("client", "name", "", "DHCPv4 client",
				leaf("interface", "iface", "interfaces", "client interface"),
				leaf("hostname", "name", "", "client hostname"),
				leaf("renew-time", "seconds", "", "renewal time"),
			),
		),
		kw("dhcpv6-pd", "DHCPv6 prefix delegation",
			inst("client", "name", "", "DHCPv6-PD client",
				leaf("interface", "iface", "interfaces", "client interface"),
				leaf("prefix-length", "bits", "", "requested prefix length"),
				leaf("renew-time", "seconds", "", "renewal time"),
			),
		),
		inst("router-advertisement", "iface", "interfaces", "IPv6 router advertisement",
			leaf("pd-client", "name", "", "DHCPv6-PD client providing prefixes"),
			leaf("prefix-length", "bits", "", "LAN prefix length"),
			leaf("lifetime", "seconds", "", "router lifetime"),
			leaf("valid-lifetime", "seconds", "", "prefix valid lifetime"),
			leaf("preferred-lifetime", "seconds", "", "prefix preferred lifetime"),
			flag("managed", "managed address configuration flag"),
			flag("other-config", "other configuration flag"),
		),
	)
	limit := func(name, desc string) *Node {
		return kw(name, desc,
			leaf("maximum", "number", "", "most a system may use"),
			leaf("reserved", "number", "", "amount kept for a system"),
		)
	}
	securityProfile := inst("security-profile", "name", "security-profiles", "resource limits of logical systems",
		limit("zone", "security zones"),
		limit("policy", "security policies"),
		limit("flow-session", "sessions"),
		limit("nat-source-rule", "source NAT rules"),
		limit("nat-destination-rule", "destination NAT rules"),
		limit("nat-static-rule", "static NAT rules"),
		leaf("logical-system", "name", "logical-systems", "logical system the profile applies to"),
		flag("root-logical-system", "apply the profile to the root system"),
	)
	login := kw("login", "login classes",
		inst("class", "name", "login-classes", "login class",
			leaf("logical-system", "name", "logical-systems", "logical system the users of the class work in"),
			trailingLeaf("permissions", "permission...", "", "not supported: roles are set under system rbac"),
		),
		inst("user", "name", "users", "user",
			leaf("class", "name", "login-classes", "login class"),
		),
	)
	system := kw("system", "system settings",
		respelled(leaf("host-name", "name", "", "system host name"), "hostname"),
		rbac,
		login,
		securityProfile,
		auth,
		snmp,
		services,
	)
	bridgeDomain := inst("bridge-domain", "name", "", "transparent bridge domain",
		alias(leaf("domain-id", "id", "", "VPP bridge domain ID"), "id"),
		alias(trailingLeaf("interface", "interface...", "interfaces", "bridge member interfaces"), "interfaces"),
	)

	legacyZone := legacy(inst("zone", "zone", "zones", "legacy zone alias"))
	legacyInterface := legacy(inst("interface", "interface", "interfaces", "legacy interface alias",
		leaf("zone", "zone", "zones", "assigned zone"),
	))
	legacyAddressBook := legacy(kw("address-book", "legacy address-book alias",
		value("address-books", "address book",
			leaf("address", "ip-or-cidr", "", "address entry"),
		),
	))
	legacyApplication := legacy(inst("application", "name", "applications", "legacy application alias",
		leaf("protocol", "protocol", "", "protocol", "tcp", "udp", "icmp", "icmpv6", "any"),
		alias(leaf("destination-port", "port", "", "destination port"), "port"),
	))
	legacyApplicationSet := legacy(inst("application-set", "name", "application-sets", "legacy application-set alias",
		leaf("application", "application", "applications", "member application"),
	))
	legacyIPsec := legacy(cloneNode(ipsec, "ipsec", "legacy IPsec alias"))
	legacyFlow := legacy(cloneNode(flow, "flow", "legacy flow alias"))
	legacyThreatFeed := legacy(cloneNode(threatFeed, "threat-feed", "legacy threat-feed alias"))
	legacyNAT := legacy(cloneNode(nat, "nat", "legacy NAT alias"))
	legacyPolicy := legacy(&Node{
		Name: "policy", Desc: "legacy policy alias", Kind: KindKeyword, Children: []*Node{
			value("", "from-zone", value("", "to-zone", value("", "policy name", leaf("match", "criteria", "", "match criteria"), leaf("then", "action", "", "policy action", "permit", "deny")))),
		},
	})

	classOfService := kw("class-of-service", "QoS classification, marking and rate limits",
		leaf("line-rate", "kbps", "", "line rate"),
		leaf("default-forwarding-class", "name", "", "default forwarding class"),
		inst("forwarding-class", "name", "", "QoS forwarding class",
			leaf("queue", "0-7", "", "queue number"),
			leaf("priority", "0-7", "", "scheduling priority"),
			leaf("dscp", "0-63", "", "egress DSCP marking"),
			leaf("rate", "kbps", "", "shaper rate"),
			leaf("burst", "bytes", "", "shaper burst"),
			leaf("police-rate", "kbps", "", "policer rate"),
			leaf("police-burst", "bytes", "", "policer burst"),
			leaf("queue-limit", "bytes", "", "queue byte limit"),
		),
		inst("classifier", "name", "", "QoS classifier",
			leaf("protocol", "protocol", "", "protocol", "any", "tcp", "udp", "icmp", "icmpv6"),
			leaf("destination-port", "port", "", "destination port"),
			leaf("source-address", "cidr", "addresses", "source address"),
			leaf("destination-address", "cidr", "addresses", "destination address"),
			leaf("dscp", "0-63", "", "match DSCP"),
			leaf("forwarding-class", "name", "", "target forwarding class"),
		),
	)

	// A logical system holds the statements below with the same syntax as the
	// root system.
	lsysSecurity := cloneNode(security, "security", "security settings")
	var lsysKept []*Node
	for _, ch := range lsysSecurity.Children {
		switch ch.Name {
		case "zones":
			for _, zone := range ch.Children {
				var kept []*Node
				for _, item := range zone.Children {
					if item.Name != "host-inbound-traffic" {
						kept = append(kept, item)
					}
				}
				zone.Children = kept
			}
			lsysKept = append(lsysKept, ch)
		case "policies", "address-book", "nat", "screen":
			lsysKept = append(lsysKept, ch)
		}
	}
	lsysSecurity.Children = lsysKept
	logicalSystems := inst("logical-systems", "name", "logical-systems", "logical system",
		kw("interfaces", "logical interfaces of the logical system",
			value("interfaces", "interface",
				leaf("unit", "unit", "", "logical unit"),
			),
		),
		leaf("table", "id", "", "routing table ID"),
		lsysSecurity,
		cloneNode(applications, "applications", applications.Desc),
		kw("routing-options", "routing options", staticRoutes()),
	)

	return kw("", "root",
		system,
		logicalSystems,
		classOfService,
		security,
		applications,
		interfaces,
		bridgeDomain,
		vrf,
		telemetry,
		routing,
		routingOptions,
		protocols,
		policyOptions,
		routingInstances,
		suricata,
		management,
		legacyZone,
		legacyInterface,
		legacyAddressBook,
		legacyApplication,
		legacyApplicationSet,
		legacyIPsec,
		legacyFlow,
		legacyThreatFeed,
		legacyNAT,
		legacyPolicy,
	)
}

func cloneNode(n *Node, name, desc string) *Node {
	c := *n
	c.Name = name
	c.Desc = desc
	c.Aliases = append([]string(nil), n.Aliases...)
	c.Legacy = false
	c.Children = make([]*Node, len(n.Children))
	for i, ch := range n.Children {
		c.Children[i] = cloneNode(ch, ch.Name, ch.Desc)
	}
	return &c
}

type match struct {
	node  *Node
	token string
}

func candidateNames(n *Node) []string {
	names := make([]string, 0, 1+len(n.Aliases))
	if n.Name != "" {
		names = append(names, n.Name)
	}
	names = append(names, n.Aliases...)
	return names
}

func resolveChild(parent *Node, tok string) (*Node, string, error) {
	var exact []match
	var prefix []match
	for _, ch := range parent.Children {
		if ch.Kind == KindValue || ch.Name == "" {
			continue
		}
		for _, name := range candidateNames(ch) {
			if name == tok {
				exact = append(exact, match{ch, tok})
			} else if tok != "" && strings.HasPrefix(name, tok) {
				prefix = append(prefix, match{ch, name})
			}
		}
	}
	if len(exact) > 0 {
		node := exact[0].node
		for _, m := range exact[1:] {
			if m.node != node {
				return nil, "", fmt.Errorf("ambiguous abbreviation %q (matches %s)", tok, strings.Join(matchTokens(exact), ", "))
			}
		}
		return node, tok, nil
	}
	if len(prefix) == 0 {
		return nil, "", errNotFound
	}
	if len(prefix) == 1 {
		return prefix[0].node, prefix[0].token, nil
	}
	same := prefix[0].node.Respelled
	for _, m := range prefix[1:] {
		same = same && m.node == prefix[0].node
	}
	if same {
		return prefix[0].node, prefix[0].node.Name, nil
	}
	return nil, "", fmt.Errorf("ambiguous abbreviation %q (matches %s)", tok, strings.Join(matchTokens(prefix), ", "))
}

var errNotFound = fmt.Errorf("not found")

func matchTokens(ms []match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.token)
	}
	sort.Strings(out)
	return out
}

func valueChild(parent *Node) *Node {
	for _, ch := range parent.Children {
		if ch.Kind == KindValue {
			return ch
		}
	}
	return nil
}

func consumeValue(tokens []string, i int) ([]string, int) {
	if i >= len(tokens) {
		return nil, i
	}
	tok := tokens[i]
	if tok == "[" {
		out := []string{tok}
		i++
		for i < len(tokens) {
			out = append(out, tokens[i])
			if tokens[i] == "]" {
				return out, i + 1
			}
			if strings.HasSuffix(tokens[i], "]") {
				return out, i + 1
			}
			i++
		}
		return out, i
	}
	if strings.HasPrefix(tok, "[") && !strings.HasSuffix(tok, "]") {
		out := []string{tok}
		i++
		for i < len(tokens) {
			out = append(out, tokens[i])
			if strings.HasSuffix(tokens[i], "]") {
				return out, i + 1
			}
			i++
		}
		return out, i
	}
	return []string{tok}, i + 1
}

// walk traverses tokens. allowPartial permits a path to end where a value is
// expected (used for completion and leaf contexts). deleteMode allows leaf
// values to be omitted and recognizes sibling keywords in their place.
func walk(tokens []string, allowPartial, deleteMode bool) (*WalkResult, error) {
	res := &WalkResult{Current: root}
	cur := root
	var stack []*Node
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		child, matched, err := resolveChild(cur, tok)
		if err != nil && err != errNotFound {
			return nil, err
		}
		if err == nil && child != nil {
			switch child.Kind {
			case KindKeyword:
				res.Path = append(res.Path, matched)
				res.Canonical = append(res.Canonical, child.Name)
				res.Segments = append(res.Segments, Segment{Node: child, Tokens: []string{matched}})
				stack = append(stack, cur)
				cur = child
				i++
				res.Current = cur
				res.Leaf = nil
				res.Pending = nil
				continue
			case KindInstance:
				res.Path = append(res.Path, matched)
				res.Canonical = append(res.Canonical, child.Name)
				if i+1 >= len(tokens) {
					if allowPartial {
						res.Current = cur
						res.Pending = child
						res.Segments = append(res.Segments, Segment{Node: child, Tokens: []string{matched}})
						return res, nil
					}
					return nil, fmt.Errorf("%s requires a value", child.Name)
				}
				val := tokens[i+1]
				res.Path = append(res.Path, val)
				res.Canonical = append(res.Canonical, val)
				res.Segments = append(res.Segments, Segment{Node: child, Tokens: []string{matched, val}})
				stack = append(stack, cur)
				cur = child
				i += 2
				res.Current = cur
				res.Leaf = nil
				res.Pending = nil
				continue
			case KindLeaf:
				res.Path = append(res.Path, matched)
				res.Canonical = append(res.Canonical, child.Name)
				seg := []string{matched}
				if child.Trailing {
					if i+1 < len(tokens) {
						rest := tokens[i+1:]
						res.Path = append(res.Path, rest...)
						res.Canonical = append(res.Canonical, rest...)
						seg = append(seg, rest...)
						i = len(tokens)
					} else {
						i++
					}
					res.Segments = append(res.Segments, Segment{Node: child, Tokens: seg, Leaf: true})
					res.Leaf = child
					res.Current = cur
					if allowPartial && i >= len(tokens) {
						res.Pending = child
					} else {
						res.Pending = nil
					}
					return res, nil
				}
				if child.NeedsValue() {
					omit := false
					if i+1 >= len(tokens) {
						if allowPartial {
							res.Segments = append(res.Segments, Segment{Node: child, Tokens: seg, Leaf: true})
							res.Current = cur
							res.Pending = child
							res.Leaf = child
							return res, nil
						}
						if deleteMode {
							omit = true
						} else {
							return nil, fmt.Errorf("%s requires a value", child.Name)
						}
					} else if deleteMode && canStartSibling(cur, stack, tokens[i+1]) {
						omit = true
					}
					if !omit {
						vals, next := consumeValue(tokens, i+1)
						res.Path = append(res.Path, vals...)
						res.Canonical = append(res.Canonical, vals...)
						seg = append(seg, vals...)
						i = next
					} else {
						i++
					}
				} else {
					i++
				}
				res.Segments = append(res.Segments, Segment{Node: child, Tokens: seg, Leaf: true})
				res.Leaf = child
				res.Current = cur
				res.Pending = nil
				continue
			case KindFlag:
				res.Path = append(res.Path, matched)
				res.Canonical = append(res.Canonical, child.Name)
				res.Segments = append(res.Segments, Segment{Node: child, Tokens: []string{matched}, Leaf: true})
				res.Leaf = child
				res.Current = cur
				res.Pending = nil
				i++
				continue
			}
		}
		if vc := valueChild(cur); vc != nil {
			res.Path = append(res.Path, tok)
			res.Canonical = append(res.Canonical, tok)
			res.Segments = append(res.Segments, Segment{Node: vc, Tokens: []string{tok}})
			stack = append(stack, cur)
			cur = vc
			i++
			res.Current = cur
			res.Leaf = nil
			res.Pending = nil
			continue
		}
		if len(stack) > 0 {
			cur = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			continue
		}
		// Unknown keyword at root/current context.
		if cur == root {
			return nil, fmt.Errorf("unknown keyword %q", tok)
		}
		return nil, fmt.Errorf("unknown keyword %q", tok)
	}
	res.Current = cur
	return res, nil
}

func canStartSibling(cur *Node, stack []*Node, tok string) bool {
	if child, _, err := resolveChild(cur, tok); err == nil && child != nil {
		return true
	}
	for i := len(stack) - 1; i >= 0; i-- {
		if child, _, err := resolveChild(stack[i], tok); err == nil && child != nil {
			return true
		}
	}
	return false
}

// NormalizePath resolves keywords and aliases in an edit path and expands the
// legacy shorthand roots into their canonical hierarchy where possible.
func NormalizePath(tokens []string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	tokens = expandLegacyPath(tokens)
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil, err
	}
	if res.Pending != nil && res.Pending.Kind == KindInstance && len(res.Pending.Children) == 0 {
		return nil, fmt.Errorf("%s requires a value", res.Pending.Name)
	}
	return res.Path, nil
}

// CanonicalPath resolves tokens to canonical schema keywords and values.
func CanonicalPath(tokens []string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	tokens = expandLegacyPath(tokens)
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil, err
	}
	return res.Canonical, nil
}

// ValidPath reports whether tokens form a supported configuration hierarchy.
func ValidPath(tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	res, err := walk(tokens, true, false)
	if err != nil {
		return false
	}
	if res.Pending != nil && res.Pending.Kind == KindInstance {
		return len(res.Pending.Children) > 0
	}
	if res.Pending != nil && res.Pending.Kind == KindLeaf {
		return true
	}
	if res.Leaf != nil && res.Leaf.Kind == KindFlag {
		// Flags are leaves, not useful edit containers.
		return false
	}
	return res.Current != nil
}

func expandLegacyPath(tokens []string) []string {
	if len(tokens) == 0 {
		return tokens
	}
	first := tokens[0]
	// Resolve the root keyword (allowing abbreviations).
	var rootNode *Node
	if child, _, err := resolveChild(root, first); err == nil && child != nil {
		rootNode = child
	}
	if rootNode == nil || !rootNode.Legacy {
		return tokens
	}
	rest := tokens[1:]
	switch rootNode.Name {
	case "zone":
		if len(rest) >= 1 {
			return append([]string{"security", "zones", "security-zone"}, rest...)
		}
	case "interface":
		return append([]string{"interfaces"}, rest...)
	case "address-book":
		return append([]string{"security", "address-book"}, rest...)
	case "application":
		return append([]string{"applications", "application"}, rest...)
	case "application-set":
		return append([]string{"applications", "application-set"}, rest...)
	case "ipsec":
		return append([]string{"security", "ipsec"}, rest...)
	case "flow":
		return append([]string{"security", "flow"}, rest...)
	case "threat-feed":
		return append([]string{"security", "threat-feed"}, rest...)
	case "nat":
		return append([]string{"security", "nat"}, rest...)
	case "policy":
		// Legacy policy <from> <to> <name> ... maps to the canonical policy path.
		if len(rest) >= 3 {
			return append([]string{"security", "policies", "from-zone", rest[0], "to-zone", rest[1], "policy", rest[2]}, rest[3:]...)
		}
	}
	return tokens
}

// NormalizeCommand resolves abbreviations in a set/delete command without
// rewriting legacy root aliases (so compatibility syntax keeps its semantics).
func NormalizeCommand(tokens []string, deleteMode bool) ([]string, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("incomplete command")
	}
	if child, matched, err := resolveChild(root, tokens[0]); err == nil && child != nil {
		if child.Legacy && child.Name == "policy" {
			return append([]string{matched}, tokens[1:]...), nil
		}
	}
	res, err := walk(tokens, false, deleteMode)
	if err != nil {
		return nil, err
	}
	return res.Path, nil
}

// ParentPath removes the last logical hierarchy level from path.
func ParentPath(path []string) []string {
	if len(path) == 0 {
		return nil
	}
	res, err := walk(path, true, false)
	if err == nil && len(res.Segments) > 0 {
		last := res.Segments[len(res.Segments)-1]
		n := len(res.Path) - len(last.Tokens)
		if n < 0 {
			n = 0
		}
		return append([]string(nil), res.Path[:n]...)
	}
	return append([]string(nil), path[:len(path)-1]...)
}

// Complete returns completion candidates after the supplied tokens. lookup
// supplies configured values for dynamic nodes.
func Complete(tokens []string, lookup Lookup) []Candidate {
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil
	}
	if res.Pending != nil {
		return valueCandidates(res.Pending, res.Canonical, lookup)
	}
	parent := res.Current
	if parent == nil {
		return nil
	}
	var out []Candidate
	for _, ch := range parent.Children {
		if ch.Kind == KindValue {
			if ch.Dynamic != "" && lookup != nil {
				desc := ch.ValueDesc
				if desc == "" {
					desc = ch.Desc
				}
				for _, v := range lookup(ch.Dynamic, res.Canonical) {
					out = append(out, Candidate{Text: v, Desc: desc})
				}
			} else if len(ch.Values) > 0 {
				for _, v := range ch.Values {
					out = append(out, Candidate{Text: v, Desc: ch.ValueDesc})
				}
			}
			continue
		}
		if ch.Name == "" {
			continue
		}
		desc := ch.Desc
		if ch.Kind == KindInstance && ch.ValueLabel != "" && desc == "" {
			desc = ch.ValueLabel
		}
		out = append(out, Candidate{Text: ch.Name, Desc: desc})
	}
	return out
}

func valueCandidates(n *Node, path []string, lookup Lookup) []Candidate {
	var out []Candidate
	desc := n.ValueDesc
	if desc == "" {
		desc = n.Desc
	}
	if n.Dynamic != "" && lookup != nil {
		for _, v := range lookup(n.Dynamic, path) {
			out = append(out, Candidate{Text: v, Desc: desc})
		}
	}
	if len(n.Values) > 0 {
		for _, v := range n.Values {
			out = append(out, Candidate{Text: v, Desc: desc})
		}
	}
	return out
}

// nodeOrder numbers the schema nodes in declaration order.
var nodeOrder = func() map[*Node]int {
	order := map[*Node]int{}
	var visit func(n *Node)
	visit = func(n *Node) {
		if _, seen := order[n]; seen {
			return
		}
		order[n] = len(order)
		for _, ch := range n.Children {
			visit(ch)
		}
	}
	visit(root)
	return order
}()

// TakesText reports whether tokens end in a statement whose value is free
// text: the words that follow are one value, however many they are.
func TakesText(tokens []string) bool {
	res, err := walk(tokens, true, false)
	if err != nil || res.Leaf == nil || len(res.Segments) == 0 {
		return false
	}
	return res.Segments[len(res.Segments)-1].Leaf && res.Leaf.Trailing && res.Leaf.ValueLabel == "text"
}

// Container divides a configuration path at its innermost complete level.
// container is the canonical path of the keyword and instance levels that are
// complete; rest is what the path names inside that level: the keyword of an
// instance whose name is not given, an instance that can hold nothing, or the
// start of a statement. A path is a
// descent: unlike a set command, it cannot continue with a statement of an
// enclosing level, and the error names the first word that does.
func Container(tokens []string) (container, rest []string, err error) {
	if len(tokens) == 0 {
		return nil, nil, nil
	}
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil, nil, err
	}
	cur := root
	used := 0
	inside := false
	for _, seg := range res.Segments {
		if seg.Node == nil || len(seg.Tokens) == 0 {
			return nil, nil, fmt.Errorf("unknown keyword %q", strings.Join(tokens, " "))
		}
		child := false
		for _, ch := range cur.Children {
			if ch == seg.Node {
				child = true
				break
			}
		}
		// A named instance that holds nothing is a statement of its level.
		level := !seg.Leaf && !(seg.Node.Kind == KindInstance && (len(seg.Tokens) < 2 || len(seg.Node.Children) == 0))
		if !child || (inside && level) {
			where := "the top level"
			if used > 0 {
				where = strings.Join(res.Canonical[:used], " ")
			}
			return nil, nil, fmt.Errorf("%q is not a statement of %s", seg.Tokens[0], where)
		}
		if !level {
			inside = true
			continue
		}
		used += len(seg.Tokens)
		cur = seg.Node
	}
	if used > len(res.Canonical) {
		return nil, nil, fmt.Errorf("unknown keyword %q", strings.Join(tokens, " "))
	}
	return append([]string(nil), res.Canonical[:used]...), append([]string(nil), res.Canonical[used:]...), nil
}

// Split divides a configuration path into the hierarchy levels that enclose
// it and the statement at the innermost level. Keyword and instance levels
// are returned with their canonical names; the statement starts at the first
// leaf and keeps the tokens as written. order holds the schema position of
// each level followed by that of the statement, for sorting siblings into a
// stable order. ok is false when tokens do not form a path known to the
// schema.
func Split(tokens []string) (levels [][]string, statement []string, order []int, ok bool) {
	if len(tokens) == 0 {
		return nil, nil, nil, true
	}
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil, nil, nil, false
	}
	used := 0
	for _, seg := range res.Segments {
		if seg.Leaf {
			order = append(order, nodeOrder[seg.Node])
			break
		}
		level := append([]string(nil), seg.Tokens...)
		if seg.Node != nil && seg.Node.Name != "" {
			level[0] = seg.Node.Name
		}
		levels = append(levels, level)
		order = append(order, nodeOrder[seg.Node])
		used += len(seg.Tokens)
	}
	if used > len(tokens) {
		return nil, nil, nil, false
	}
	return levels, append([]string(nil), tokens[used:]...), order, true
}

// NamedLevels reports, for each level Split returns for tokens, whether the
// level is an entry the operator named, such as a zone or a policy, rather
// than a fixed keyword.
func NamedLevels(tokens []string) []bool {
	res, err := walk(tokens, true, false)
	if err != nil {
		return nil
	}
	var named []bool
	for _, seg := range res.Segments {
		if seg.Leaf {
			break
		}
		named = append(named, seg.Node != nil && (seg.Node.Kind == KindInstance || seg.Node.Kind == KindValue))
	}
	return named
}
