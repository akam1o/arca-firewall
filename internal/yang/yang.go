// Package yang embeds the arca-firewall YANG configuration model.
package yang

import _ "embed"

// Module is the YANG module name.
const Module = "arca-firewall"

// Namespace is the YANG/NETCONF configuration namespace.
const Namespace = "urn:arca-firewall:config:1.0"

// Revision is the published module revision.
const Revision = "2026-12-31"

// Capability returns the NETCONF capability URI advertising the module.
func Capability() string {
	return Namespace + "?module=" + Module + "&revision=" + Revision
}

// Source returns the embedded YANG module text.
//
//go:embed arca-firewall.yang
var Source string
