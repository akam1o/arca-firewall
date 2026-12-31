package config

// RedactedClone returns a deep copy of the configuration with secret material
// cleared while preserving non-secret structure for display and read APIs.
func (c Config) RedactedClone() Config {
	out := c.Clone()
	for i := range out.IPsecProfiles {
		out.IPsecProfiles[i].PreSharedKey = ""
	}
	for _, p := range out.IKEPolicies {
		if p != nil {
			p.PreSharedKey = ""
		}
	}
	for _, ra := range out.IKERemoteAccesses {
		if ra != nil {
			ra.PreSharedKey = ""
		}
	}
	for _, wg := range out.WireGuardInterfaces {
		if wg == nil {
			continue
		}
		wg.PrivateKey = ""
		for _, peer := range wg.Peers {
			if peer != nil {
				peer.PreSharedKey = ""
			}
		}
	}
	if out.Routing != nil && out.Routing.BGP != nil {
		for i := range out.Routing.BGP.Neighbors {
			out.Routing.BGP.Neighbors[i].Password = ""
		}
	}
	if out.Auth != nil {
		if out.Auth.RADIUS != nil {
			for i := range out.Auth.RADIUS.Servers {
				out.Auth.RADIUS.Servers[i].Secret = ""
			}
		}
		if out.Auth.TACACS != nil {
			for i := range out.Auth.TACACS.Servers {
				out.Auth.TACACS.Servers[i].Secret = ""
			}
		}
		if out.Auth.OIDC != nil {
			for _, p := range out.Auth.OIDC.Providers {
				if p != nil {
					p.ClientSecret = ""
				}
			}
		}
		for _, t := range out.Auth.APITokens {
			if t != nil {
				t.Token = ""
			}
		}
	}
	if out.SNMP != nil {
		for _, u := range out.SNMP.Users {
			if u != nil {
				u.AuthPassword = ""
				u.PrivPassword = ""
			}
		}
	}
	return out
}
