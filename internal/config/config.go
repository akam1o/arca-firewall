// Package config defines the arca-firewall configuration model, validation,
// rendering and candidate edit operations.
package config

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

const (
	DefaultSessionLimit   = 100000
	DefaultTCPEstablished = 3600
	DefaultTCPUnreplied   = 30
	DefaultUDPTimeout     = 30
	DefaultICMPTimeout    = 30

	LocalZone = "local"
)

// Config is the complete firewall configuration. Policies are evaluated in
// first-match order within each from-zone/to-zone pair.
type Config struct {
	SchemaVersion       int                            `json:"schema_version,omitempty"`
	Hostname            string                         `json:"hostname,omitempty"`
	AddressBooks        map[string][]string            `json:"address_books,omitempty"`
	NamedAddresses      map[string]NamedAddress        `json:"named_addresses,omitempty"`
	AddressSets         map[string]AddressSet          `json:"address_sets,omitempty"`
	Schedules           map[string]Schedule            `json:"schedules,omitempty"`
	VLANs               map[string]VLANSpec            `json:"vlans,omitempty"`
	InterfaceConfigs    map[string]*InterfaceConfig    `json:"interface_configs,omitempty"`
	BridgeDomains       map[string]*BridgeDomain       `json:"bridge_domains,omitempty"`
	InterfaceVRFs       map[string]string              `json:"interface_vrfs,omitempty"`
	Bonds               map[string]BondSpec            `json:"bonds,omitempty"`
	VRFs                map[string]VRFSpec             `json:"vrfs,omitempty"`
	ZoneProtections     map[string]ZoneProtection      `json:"zone_protections,omitempty"`
	Telemetry           *TelemetryConfig               `json:"telemetry,omitempty"`
	RBAC                *RBACConfig                    `json:"rbac,omitempty"`
	Auth                *AuthConfig                    `json:"auth,omitempty"`
	SNMP                *SNMPConfig                    `json:"snmp,omitempty"`
	DNSResolved         map[string][]string            `json:"-"`
	Applications        map[string]Application         `json:"applications,omitempty"`
	ApplicationSets     map[string]ApplicationSet      `json:"application_sets,omitempty"`
	Zones               []string                       `json:"zones,omitempty"`
	Interfaces          map[string]string              `json:"interfaces,omitempty"`
	NATRules            []NATRule                      `json:"nat_rules,omitempty"`
	NATRuleSets         map[string]*NATRuleSet         `json:"nat_rule_sets,omitempty"`
	NATPools            map[string]NATPool             `json:"nat_pools,omitempty"`
	ScreenProfiles      map[string]*ScreenProfile      `json:"screen_profiles,omitempty"`
	ZoneScreens         map[string]string              `json:"zone_screens,omitempty"`
	ZoneHostInbound     map[string]HostInboundTraffic  `json:"zone_host_inbound,omitempty"`
	IPsecProfiles       []IPsecProfile                 `json:"ipsec_profiles,omitempty"`
	IPsecLocalKey       string                         `json:"ipsec_local_key,omitempty"`
	IKEProposals        map[string]*IKEProposal        `json:"ike_proposals,omitempty"`
	IKEPolicies         map[string]*IKEPolicy          `json:"ike_policies,omitempty"`
	IKEGateways         map[string]*IKEGateway         `json:"ike_gateways,omitempty"`
	IPsecProposals      map[string]*IPsecProposal      `json:"ipsec_proposals,omitempty"`
	IPsecPolicies       map[string]*IPsecPolicy        `json:"ipsec_policies,omitempty"`
	IPsecVPNs           map[string]*IPsecVPN           `json:"ipsec_vpns,omitempty"`
	IKERemoteAccesses   map[string]*IKERemoteAccess    `json:"ike_remote_accesses,omitempty"`
	WireGuardInterfaces map[string]*WireGuardInterface `json:"wireguard_interfaces,omitempty"`
	NAT64               *NAT64Config                   `json:"nat64,omitempty"`
	NPTv6Bindings       map[string]*NPTv6Binding       `json:"nptv6_bindings,omitempty"`
	CGNATRules          map[string]*CGNATRule          `json:"cgnat_rules,omitempty"`
	Suricata            SuricataConfig                 `json:"suricata"`
	ThreatFeeds         map[string]ThreatFeed          `json:"threat_feeds,omitempty"`
	PolicyTests         map[string]PolicyTest          `json:"policy_tests,omitempty"`
	Services            *ServicesConfig                `json:"services,omitempty"`
	QoS                 *QoSConfig                     `json:"qos,omitempty"`
	PKI                 *PKIConfig                     `json:"pki,omitempty"`
	Routing             *RoutingConfig                 `json:"routing,omitempty"`
	Management          *ManagementConfig              `json:"management,omitempty"`
	Policies            []Policy                       `json:"policies,omitempty"`
	Flow                Flow                           `json:"flow"`
}

// NATRule describes SNAT, DNAT or static NAT.
type NATRule struct {
	Name                     string `json:"name"`
	RuleSet                  string `json:"rule_set,omitempty"`
	Kind                     string `json:"kind"` // snat, dnat, static, twice, hairpin
	FromZone                 string `json:"from_zone,omitempty"`
	ToZone                   string `json:"to_zone,omitempty"`
	Protocol                 string `json:"protocol,omitempty"`
	DestinationPort          int    `json:"destination_port,omitempty"`
	Application              string `json:"application,omitempty"`
	SourceAddress            string `json:"source_address,omitempty"`
	SourceAddressBook        string `json:"source_address_book,omitempty"`
	DestinationAddress       string `json:"destination_address,omitempty"`
	DestinationAddressBook   string `json:"destination_address_book,omitempty"`
	TranslateSource          string `json:"translate_source,omitempty"`
	TranslateSourcePool      string `json:"translate_source_pool,omitempty"`
	TranslateDestination     string `json:"translate_destination,omitempty"`
	TranslateDestinationPool string `json:"translate_destination_pool,omitempty"`
	TranslatePort            int    `json:"translate_port,omitempty"`
	PortRangeStart           int    `json:"port_range_start,omitempty"`
	PortRangeEnd             int    `json:"port_range_end,omitempty"`
	InternalZone             string `json:"internal_zone,omitempty"`
	ExternalZone             string `json:"external_zone,omitempty"`
	InternalAddress          string `json:"internal_address,omitempty"`
	ExternalAddress          string `json:"external_address,omitempty"`
}

// IPsecProfile describes an IKEv2 site-to-site VPN profile applied to the VPP
// IKEv2/IPsec plugins. The tunnel interface is named ipsec-<Name>. Endpoints
// and traffic selectors may be IPv4 or IPv6.
type IPsecProfile struct {
	Name                  string                 `json:"name"`
	Zone                  string                 `json:"zone"`
	Interface             string                 `json:"interface"`
	LocalAddress          string                 `json:"local_address"`
	RemoteAddress         string                 `json:"remote_address"`
	LocalID               string                 `json:"local_id,omitempty"`
	RemoteID              string                 `json:"remote_id,omitempty"`
	LocalTrafficSelector  string                 `json:"local_traffic_selector"`
	RemoteTrafficSelector string                 `json:"remote_traffic_selector"`
	TrafficSelectors      []IPsecTrafficSelector `json:"traffic_selectors,omitempty"`
	PreSharedKey          string                 `json:"pre_shared_key"`
	AuthMethod            string                 `json:"auth_method,omitempty"`
	CertificateFile       string                 `json:"certificate_file,omitempty"`
	DisableNATTraversal   bool                   `json:"disable_nat_traversal,omitempty"`
	UDPEncapsulation      bool                   `json:"udp_encapsulation,omitempty"`
	Protocol              string                 `json:"protocol,omitempty"`
	PortRangeStart        int                    `json:"port_range_start,omitempty"`
	PortRangeEnd          int                    `json:"port_range_end,omitempty"`
	Initiator             bool                   `json:"initiator,omitempty"`
	TunnelInterfaceName   string                 `json:"tunnel_interface,omitempty"`
	IKEEncryption         string                 `json:"ike_encryption,omitempty"`
	IKEIntegrity          string                 `json:"ike_integrity,omitempty"`
	IKEDHGroup            string                 `json:"ike_dh_group,omitempty"`
	ESPEncryption         string                 `json:"esp_encryption,omitempty"`
	ESPIntegrity          string                 `json:"esp_integrity,omitempty"`
}

// TunnelInterface returns the deterministic VPP interface name for this profile.
func (p IPsecProfile) TunnelInterface() string {
	if p.TunnelInterfaceName != "" {
		return p.TunnelInterfaceName
	}
	return "ipsec-" + p.Name
}

// SuricataConfig configures Suricata EVE JSON alert ingestion and optional
// automatic source blocking.
type SuricataConfig struct {
	Enabled           bool   `json:"enabled"`
	EveLog            string `json:"eve_log"`
	BlockAlerts       bool   `json:"block_alerts"`
	BlockTimeout      int    `json:"block_timeout"`
	Mode              string `json:"mode,omitempty"`
	FailurePolicy     string `json:"failure_policy,omitempty"`
	InspectionTimeout int    `json:"inspection_timeout,omitempty"`
	VerdictSocket     string `json:"verdict_socket,omitempty"`
	VerdictCommand    string `json:"verdict_command,omitempty"`
}

// DefaultSuricata returns the default Suricata integration settings.
func DefaultSuricata() SuricataConfig {
	return SuricataConfig{
		EveLog: "/var/log/suricata/eve.json", BlockTimeout: 300,
		Mode: SuricataModeIDS, FailurePolicy: SuricataFailurePass,
		InspectionTimeout: 1000,
		VerdictSocket:     "/run/arca-firewall/suricata-verdict.sock",
	}
}

// ManagementConfig holds management-plane access restrictions.
type ManagementConfig struct {
	AllowedSources []string `json:"allowed_sources,omitempty"`
}

// Application defines a reusable protocol and destination port match.
type Application struct {
	Protocol        string `json:"protocol"` // tcp, udp, icmp, any
	DestinationPort int    `json:"destination_port,omitempty"`
}

// ApplicationSet groups named applications.
type ApplicationSet struct {
	Members []string `json:"members,omitempty"`
}

// Flow holds session table and timeout settings.
type Flow struct {
	SessionLimit   int               `json:"session_limit"`
	TCPEstablished int               `json:"tcp_established"`
	TCPUnreplied   int               `json:"tcp_unreplied"`
	UDPTimeout     int               `json:"udp_timeout"`
	ICMPTimeout    int               `json:"icmp_timeout"`
	TraceOptions   *FlowTraceOptions `json:"trace_options,omitempty"`
}

// Policy is a single first-match policy rule.
type Policy struct {
	Name                   string   `json:"name"`
	FromZone               string   `json:"from_zone"`
	ToZone                 string   `json:"to_zone"`
	Protocol               string   `json:"protocol,omitempty"` // tcp, udp, icmp, any
	DestinationPort        int      `json:"destination_port,omitempty"`
	Application            string   `json:"application,omitempty"`
	SourceAddress          string   `json:"source_address,omitempty"`
	SourceAddressBook      string   `json:"source_address_book,omitempty"`
	SourceAddressRefs      []string `json:"source_address_refs,omitempty"`
	DestinationAddress     string   `json:"destination_address,omitempty"`
	DestinationAddressBook string   `json:"destination_address_book,omitempty"`
	DestinationAddressRefs []string `json:"destination_address_refs,omitempty"`
	Description            string   `json:"description,omitempty"`
	SchedulerName          string   `json:"scheduler_name,omitempty"`
	LogSessionInit         bool     `json:"log_session_init,omitempty"`
	LogSessionClose        bool     `json:"log_session_close,omitempty"`
	Action                 string   `json:"action"` // permit, deny
	Inspect                bool     `json:"inspect,omitempty"`
	Inactive               bool     `json:"inactive,omitempty"`
}

// NewDefault returns an empty configuration with default flow settings.
func NewDefault() Config {
	return Config{
		SchemaVersion:       1,
		AddressBooks:        map[string][]string{},
		NATPools:            map[string]NATPool{},
		NATRuleSets:         map[string]*NATRuleSet{},
		ScreenProfiles:      map[string]*ScreenProfile{},
		ZoneScreens:         map[string]string{},
		ZoneHostInbound:     map[string]HostInboundTraffic{},
		IKEProposals:        map[string]*IKEProposal{},
		IKEPolicies:         map[string]*IKEPolicy{},
		IKEGateways:         map[string]*IKEGateway{},
		IPsecProposals:      map[string]*IPsecProposal{},
		IPsecPolicies:       map[string]*IPsecPolicy{},
		IPsecVPNs:           map[string]*IPsecVPN{},
		IKERemoteAccesses:   map[string]*IKERemoteAccess{},
		WireGuardInterfaces: map[string]*WireGuardInterface{},
		NPTv6Bindings:       map[string]*NPTv6Binding{},
		CGNATRules:          map[string]*CGNATRule{},
		NamedAddresses:      map[string]NamedAddress{},
		AddressSets:         map[string]AddressSet{},
		Schedules:           map[string]Schedule{},
		VLANs:               map[string]VLANSpec{},
		InterfaceConfigs:    map[string]*InterfaceConfig{},
		BridgeDomains:       map[string]*BridgeDomain{},
		InterfaceVRFs:       map[string]string{},
		Bonds:               map[string]BondSpec{},
		VRFs:                map[string]VRFSpec{},
		ZoneProtections:     map[string]ZoneProtection{},
		Applications:        map[string]Application{},
		ApplicationSets:     map[string]ApplicationSet{},
		Interfaces:          map[string]string{},
		Suricata:            DefaultSuricata(),
		PolicyTests:         map[string]PolicyTest{},
		Flow:                DefaultFlow(),
	}
}

// DefaultFlow returns default flow settings.
func DefaultFlow() Flow {
	return Flow{
		SessionLimit:   DefaultSessionLimit,
		TCPEstablished: DefaultTCPEstablished,
		TCPUnreplied:   DefaultTCPUnreplied,
		UDPTimeout:     DefaultUDPTimeout,
		ICMPTimeout:    DefaultICMPTimeout,
	}
}

// EnsureDefaults fills zero-valued flow settings with defaults and initializes maps.
func (c *Config) EnsureDefaults() {
	if c.SchemaVersion == 0 {
		c.SchemaVersion = 1
	}
	d := DefaultFlow()
	if c.Flow.SessionLimit == 0 {
		c.Flow.SessionLimit = d.SessionLimit
	}
	if c.Flow.TCPEstablished == 0 {
		c.Flow.TCPEstablished = d.TCPEstablished
	}
	if c.Flow.TCPUnreplied == 0 {
		c.Flow.TCPUnreplied = d.TCPUnreplied
	}
	if c.Flow.UDPTimeout == 0 {
		c.Flow.UDPTimeout = d.UDPTimeout
	}
	if c.Flow.ICMPTimeout == 0 {
		c.Flow.ICMPTimeout = d.ICMPTimeout
	}
	if c.AddressBooks == nil {
		c.AddressBooks = map[string][]string{}
	}
	if c.NATPools == nil {
		c.NATPools = map[string]NATPool{}
	}
	if c.NATRuleSets == nil {
		c.NATRuleSets = map[string]*NATRuleSet{}
	}
	if c.ScreenProfiles == nil {
		c.ScreenProfiles = map[string]*ScreenProfile{}
	}
	if c.ZoneScreens == nil {
		c.ZoneScreens = map[string]string{}
	}
	if c.ZoneHostInbound == nil {
		c.ZoneHostInbound = map[string]HostInboundTraffic{}
	}
	if c.IKEProposals == nil {
		c.IKEProposals = map[string]*IKEProposal{}
	}
	if c.IKEPolicies == nil {
		c.IKEPolicies = map[string]*IKEPolicy{}
	}
	if c.IKEGateways == nil {
		c.IKEGateways = map[string]*IKEGateway{}
	}
	if c.IPsecProposals == nil {
		c.IPsecProposals = map[string]*IPsecProposal{}
	}
	if c.IPsecPolicies == nil {
		c.IPsecPolicies = map[string]*IPsecPolicy{}
	}
	if c.IPsecVPNs == nil {
		c.IPsecVPNs = map[string]*IPsecVPN{}
	}
	if c.IKERemoteAccesses == nil {
		c.IKERemoteAccesses = map[string]*IKERemoteAccess{}
	}
	if c.WireGuardInterfaces == nil {
		c.WireGuardInterfaces = map[string]*WireGuardInterface{}
	}
	if c.NPTv6Bindings == nil {
		c.NPTv6Bindings = map[string]*NPTv6Binding{}
	}
	if c.CGNATRules == nil {
		c.CGNATRules = map[string]*CGNATRule{}
	}
	if c.NamedAddresses == nil {
		c.NamedAddresses = map[string]NamedAddress{}
	}
	if c.AddressSets == nil {
		c.AddressSets = map[string]AddressSet{}
	}
	if c.Schedules == nil {
		c.Schedules = map[string]Schedule{}
	}
	if c.VLANs == nil {
		c.VLANs = map[string]VLANSpec{}
	}
	if c.InterfaceConfigs == nil {
		c.InterfaceConfigs = map[string]*InterfaceConfig{}
	}
	if c.InterfaceVRFs == nil {
		c.InterfaceVRFs = map[string]string{}
	}
	if c.Bonds == nil {
		c.Bonds = map[string]BondSpec{}
	}
	if c.VRFs == nil {
		c.VRFs = map[string]VRFSpec{}
	}
	if c.ZoneProtections == nil {
		c.ZoneProtections = map[string]ZoneProtection{}
	}
	if c.Applications == nil {
		c.Applications = map[string]Application{}
	}
	if c.ApplicationSets == nil {
		c.ApplicationSets = map[string]ApplicationSet{}
	}
	if c.Interfaces == nil {
		c.Interfaces = map[string]string{}
	}
	ds := DefaultSuricata()
	if c.Suricata.EveLog == "" {
		c.Suricata.EveLog = ds.EveLog
	}
	if c.Suricata.BlockTimeout <= 0 {
		c.Suricata.BlockTimeout = ds.BlockTimeout
	}
	if c.Suricata.Mode == "" {
		c.Suricata.Mode = ds.Mode
	}
	if c.Suricata.FailurePolicy == "" {
		c.Suricata.FailurePolicy = ds.FailurePolicy
	}
	if c.Suricata.InspectionTimeout <= 0 {
		c.Suricata.InspectionTimeout = ds.InspectionTimeout
	}
	if c.Suricata.VerdictSocket == "" {
		c.Suricata.VerdictSocket = ds.VerdictSocket
	}
	if c.ThreatFeeds == nil {
		c.ThreatFeeds = map[string]ThreatFeed{}
	}
	if c.PolicyTests == nil {
		c.PolicyTests = map[string]PolicyTest{}
	}
	if c.Services != nil {
		c.ensureServices()
	}
	if c.QoS != nil {
		c.ensureQoS()
	}
	if c.PKI != nil {
		c.ensurePKI()
	}
}

// Clone returns a deep copy of the configuration.
func (c Config) Clone() Config {
	out := c
	out.Zones = append([]string(nil), c.Zones...)
	if len(c.Policies) > 0 {
		out.Policies = make([]Policy, len(c.Policies))
		for i, p := range c.Policies {
			p.SourceAddressRefs = append([]string(nil), p.SourceAddressRefs...)
			p.DestinationAddressRefs = append([]string(nil), p.DestinationAddressRefs...)
			out.Policies[i] = p
		}
	} else {
		out.Policies = nil
	}
	out.NATRules = append([]NATRule(nil), c.NATRules...)
	out.NATPools = make(map[string]NATPool, len(c.NATPools))
	for k, v := range c.NATPools {
		out.NATPools[k] = NATPool{Addresses: append([]string(nil), v.Addresses...), PortRangeStart: v.PortRangeStart, PortRangeEnd: v.PortRangeEnd}
	}
	out.NATRuleSets = make(map[string]*NATRuleSet, len(c.NATRuleSets))
	for k, v := range c.NATRuleSets {
		if v == nil {
			out.NATRuleSets[k] = nil
			continue
		}
		rs := *v
		out.NATRuleSets[k] = &rs
	}
	out.ScreenProfiles = make(map[string]*ScreenProfile, len(c.ScreenProfiles))
	for k, v := range c.ScreenProfiles {
		if v == nil {
			out.ScreenProfiles[k] = nil
			continue
		}
		sp := *v
		out.ScreenProfiles[k] = &sp
	}
	out.ZoneScreens = make(map[string]string, len(c.ZoneScreens))
	for k, v := range c.ZoneScreens {
		out.ZoneScreens[k] = v
	}
	out.ZoneHostInbound = make(map[string]HostInboundTraffic, len(c.ZoneHostInbound))
	for k, v := range c.ZoneHostInbound {
		out.ZoneHostInbound[k] = HostInboundTraffic{
			SystemServices: append([]string(nil), v.SystemServices...),
			Protocols:      append([]string(nil), v.Protocols...),
		}
	}
	out.BridgeDomains = c.cloneBridgeDomains()
	out.IPsecProfiles = make([]IPsecProfile, len(c.IPsecProfiles))
	for i, p := range c.IPsecProfiles {
		p.TrafficSelectors = append([]IPsecTrafficSelector(nil), p.TrafficSelectors...)
		out.IPsecProfiles[i] = p
	}
	out.IKEProposals = make(map[string]*IKEProposal, len(c.IKEProposals))
	for k, v := range c.IKEProposals {
		if v != nil {
			copy := *v
			out.IKEProposals[k] = &copy
		}
	}
	out.IKEPolicies = make(map[string]*IKEPolicy, len(c.IKEPolicies))
	for k, v := range c.IKEPolicies {
		if v != nil {
			copy := *v
			copy.Proposals = append([]string(nil), v.Proposals...)
			out.IKEPolicies[k] = &copy
		}
	}
	out.IKEGateways = make(map[string]*IKEGateway, len(c.IKEGateways))
	for k, v := range c.IKEGateways {
		if v != nil {
			copy := *v
			out.IKEGateways[k] = &copy
		}
	}
	out.IPsecProposals = make(map[string]*IPsecProposal, len(c.IPsecProposals))
	for k, v := range c.IPsecProposals {
		if v != nil {
			copy := *v
			out.IPsecProposals[k] = &copy
		}
	}
	out.IPsecPolicies = make(map[string]*IPsecPolicy, len(c.IPsecPolicies))
	for k, v := range c.IPsecPolicies {
		if v != nil {
			copy := *v
			copy.Proposals = append([]string(nil), v.Proposals...)
			out.IPsecPolicies[k] = &copy
		}
	}
	out.IPsecVPNs = make(map[string]*IPsecVPN, len(c.IPsecVPNs))
	for k, v := range c.IPsecVPNs {
		if v != nil {
			copy := *v
			copy.TrafficSelectors = append([]IPsecTrafficSelector(nil), v.TrafficSelectors...)
			out.IPsecVPNs[k] = &copy
		}
	}
	out.IKERemoteAccesses = make(map[string]*IKERemoteAccess, len(c.IKERemoteAccesses))
	for k, v := range c.IKERemoteAccesses {
		if v != nil {
			cp := *v
			out.IKERemoteAccesses[k] = &cp
		}
	}
	if c.NAT64 != nil {
		n := *c.NAT64
		n.Pools = append([]NAT64Pool(nil), c.NAT64.Pools...)
		n.StaticBIB = append([]NAT64StaticBIB(nil), c.NAT64.StaticBIB...)
		out.NAT64 = &n
	}
	out.NPTv6Bindings = make(map[string]*NPTv6Binding, len(c.NPTv6Bindings))
	for k, v := range c.NPTv6Bindings {
		if v != nil {
			cp := *v
			out.NPTv6Bindings[k] = &cp
		}
	}
	out.CGNATRules = make(map[string]*CGNATRule, len(c.CGNATRules))
	for k, v := range c.CGNATRules {
		if v != nil {
			cp := *v
			out.CGNATRules[k] = &cp
		}
	}
	out.WireGuardInterfaces = make(map[string]*WireGuardInterface, len(c.WireGuardInterfaces))
	for k, v := range c.WireGuardInterfaces {
		if v == nil {
			continue
		}
		cp := *v
		cp.Peers = map[string]*WireGuardPeer{}
		for pn, peer := range v.Peers {
			if peer != nil {
				pc := *peer
				pc.AllowedIPs = append([]string(nil), peer.AllowedIPs...)
				cp.Peers[pn] = &pc
			}
		}
		out.WireGuardInterfaces[k] = &cp
	}
	out.ThreatFeeds = make(map[string]ThreatFeed, len(c.ThreatFeeds))
	for k, v := range c.ThreatFeeds {
		out.ThreatFeeds[k] = v
	}
	out.PolicyTests = make(map[string]PolicyTest, len(c.PolicyTests))
	for k, v := range c.PolicyTests {
		out.PolicyTests[k] = v
	}
	if c.Flow.TraceOptions != nil {
		t := *c.Flow.TraceOptions
		out.Flow.TraceOptions = &t
	}
	if c.Services != nil {
		s := &ServicesConfig{
			DHCPServers:          make(map[string]*DHCPServerConfig, len(c.Services.DHCPServers)),
			DHCPRelays:           make(map[string]*DHCPRelayConfig, len(c.Services.DHCPRelays)),
			DHCPClients:          make(map[string]*DHCPClientConfig, len(c.Services.DHCPClients)),
			DHCPv6PDClients:      make(map[string]*DHCPv6PDClientConfig, len(c.Services.DHCPv6PDClients)),
			RouterAdvertisements: make(map[string]*RouterAdvertisementConfig, len(c.Services.RouterAdvertisements)),
		}
		for k, v := range c.Services.DHCPServers {
			if v != nil {
				cp := *v
				s.DHCPServers[k] = &cp
			}
		}
		for k, v := range c.Services.DHCPRelays {
			if v != nil {
				cp := *v
				s.DHCPRelays[k] = &cp
			}
		}
		for k, v := range c.Services.DHCPClients {
			if v != nil {
				cp := *v
				s.DHCPClients[k] = &cp
			}
		}
		for k, v := range c.Services.DHCPv6PDClients {
			if v != nil {
				cp := *v
				s.DHCPv6PDClients[k] = &cp
			}
		}
		for k, v := range c.Services.RouterAdvertisements {
			if v != nil {
				cp := *v
				s.RouterAdvertisements[k] = &cp
			}
		}
		out.Services = s
	}
	if c.QoS != nil {
		q := &QoSConfig{
			LineRate: c.QoS.LineRate, DefaultForwardingClass: c.QoS.DefaultForwardingClass,
			ForwardingClasses: make(map[string]*ForwardingClass, len(c.QoS.ForwardingClasses)),
			Classifiers:       make(map[string]*QoSClassifier, len(c.QoS.Classifiers)),
		}
		for k, v := range c.QoS.ForwardingClasses {
			if v != nil {
				cp := *v
				if v.DSCP != nil {
					val := *v.DSCP
					cp.DSCP = &val
				}
				q.ForwardingClasses[k] = &cp
			}
		}
		for k, v := range c.QoS.Classifiers {
			if v != nil {
				cp := *v
				if v.DSCP != nil {
					val := *v.DSCP
					cp.DSCP = &val
				}
				q.Classifiers[k] = &cp
			}
		}
		out.QoS = q
	}
	if c.PKI != nil {
		p := &PKIConfig{CAs: make(map[string]*PKICA, len(c.PKI.CAs)), Certificates: make(map[string]*PKICertificate, len(c.PKI.Certificates))}
		for k, v := range c.PKI.CAs {
			if v != nil {
				cp := *v
				p.CAs[k] = &cp
			}
		}
		for k, v := range c.PKI.Certificates {
			if v != nil {
				cp := *v
				cp.Services = append([]string(nil), v.Services...)
				p.Certificates[k] = &cp
			}
		}
		out.PKI = p
	}
	if c.Routing != nil {
		r := *c.Routing
		if c.Routing.BGP != nil {
			b := *c.Routing.BGP
			b.Neighbors = append([]BGPNeighbor(nil), c.Routing.BGP.Neighbors...)
			b.Networks = append([]BGPNetwork(nil), c.Routing.BGP.Networks...)
			if c.Routing.BGP.Groups != nil {
				b.Groups = make(map[string]*BGPGroup, len(c.Routing.BGP.Groups))
				for name, g := range c.Routing.BGP.Groups {
					if g != nil {
						copyGroup := *g
						b.Groups[name] = &copyGroup
					}
				}
			}
			r.BGP = &b
		}
		if c.Routing.OSPF != nil {
			o := *c.Routing.OSPF
			o.Interfaces = append([]OSPFInterface(nil), c.Routing.OSPF.Interfaces...)
			r.OSPF = &o
		}
		if c.Routing.BFD != nil {
			b := *c.Routing.BFD
			r.BFD = &b
		}
		r.WANLinks = append([]WANLink(nil), c.Routing.WANLinks...)
		r.PolicyBasedRoutes = append([]PolicyBasedRoute(nil), c.Routing.PolicyBasedRoutes...)
		r.StaticRoutes = make([]StaticRoute, len(c.Routing.StaticRoutes))
		for i, route := range c.Routing.StaticRoutes {
			route.NextHops = append([]string(nil), route.NextHops...)
			r.StaticRoutes[i] = route
		}
		if c.Routing.PrefixLists != nil {
			r.PrefixLists = make(map[string]*PrefixList, len(c.Routing.PrefixLists))
			for name, pl := range c.Routing.PrefixLists {
				if pl != nil {
					copyPL := *pl
					copyPL.Prefixes = append([]string(nil), pl.Prefixes...)
					r.PrefixLists[name] = &copyPL
				}
			}
		}
		if c.Routing.PolicyStatements != nil {
			r.PolicyStatements = make(map[string]*PolicyStatement, len(c.Routing.PolicyStatements))
			for name, ps := range c.Routing.PolicyStatements {
				if ps == nil {
					continue
				}
				copyPS := &PolicyStatement{Terms: make([]PolicyTerm, len(ps.Terms))}
				for i, term := range ps.Terms {
					term.From.PrefixLists = append([]string(nil), term.From.PrefixLists...)
					if term.Then.Accept != nil {
						v := *term.Then.Accept
						term.Then.Accept = &v
					}
					copyPS.Terms[i] = term
				}
				r.PolicyStatements[name] = copyPS
			}
		}
		if c.Routing.RoutingInstances != nil {
			r.RoutingInstances = make(map[string]*RoutingInstance, len(c.Routing.RoutingInstances))
			for name, inst := range c.Routing.RoutingInstances {
				if inst != nil {
					copyInst := *inst
					copyInst.VRFTargetImport = append([]string(nil), inst.VRFTargetImport...)
					copyInst.VRFTargetExport = append([]string(nil), inst.VRFTargetExport...)
					copyInst.VRFImport = append([]string(nil), inst.VRFImport...)
					copyInst.VRFExport = append([]string(nil), inst.VRFExport...)
					copyInst.Interfaces = append([]string(nil), inst.Interfaces...)
					r.RoutingInstances[name] = &copyInst
				}
			}
		}
		out.Routing = &r
	}
	if c.Management != nil {
		out.Management = &ManagementConfig{AllowedSources: append([]string(nil), c.Management.AllowedSources...)}
	}
	out.Interfaces = make(map[string]string, len(c.Interfaces))
	for k, v := range c.Interfaces {
		out.Interfaces[k] = v
	}
	out.AddressBooks = make(map[string][]string, len(c.AddressBooks))
	for k, v := range c.AddressBooks {
		out.AddressBooks[k] = append([]string(nil), v...)
	}
	out.NamedAddresses = make(map[string]NamedAddress, len(c.NamedAddresses))
	for k, v := range c.NamedAddresses {
		out.NamedAddresses[k] = NamedAddress{
			Addresses: append([]string(nil), v.Addresses...),
			DNSNames:  append([]string(nil), v.DNSNames...),
		}
	}
	out.AddressSets = make(map[string]AddressSet, len(c.AddressSets))
	for k, v := range c.AddressSets {
		out.AddressSets[k] = AddressSet{Members: append([]string(nil), v.Members...)}
	}
	out.Schedules = make(map[string]Schedule, len(c.Schedules))
	for k, v := range c.Schedules {
		out.Schedules[k] = Schedule{StartTime: v.StartTime, EndTime: v.EndTime, Days: append([]string(nil), v.Days...)}
	}
	out.VLANs = make(map[string]VLANSpec, len(c.VLANs))
	for k, v := range c.VLANs {
		out.VLANs[k] = v
	}
	out.InterfaceConfigs = make(map[string]*InterfaceConfig, len(c.InterfaceConfigs))
	for k, v := range c.InterfaceConfigs {
		if v == nil {
			out.InterfaceConfigs[k] = nil
			continue
		}
		ic := *v
		if v.Tunnel != nil {
			t := *v.Tunnel
			ic.Tunnel = &t
		}
		if v.Units != nil {
			ic.Units = make(map[int]*InterfaceUnit, len(v.Units))
			for n, u := range v.Units {
				if u == nil {
					ic.Units[n] = nil
					continue
				}
				uc := *u
				if u.Families != nil {
					uc.Families = make(map[string][]string, len(u.Families))
					for fam, addrs := range u.Families {
						uc.Families[fam] = append([]string(nil), addrs...)
					}
				}
				ic.Units[n] = &uc
			}
		}
		out.InterfaceConfigs[k] = &ic
	}
	out.InterfaceVRFs = make(map[string]string, len(c.InterfaceVRFs))
	for k, v := range c.InterfaceVRFs {
		out.InterfaceVRFs[k] = v
	}
	out.Bonds = make(map[string]BondSpec, len(c.Bonds))
	for k, v := range c.Bonds {
		out.Bonds[k] = BondSpec{Mode: v.Mode, Members: append([]string(nil), v.Members...), Junos: v.Junos}
	}
	out.VRFs = make(map[string]VRFSpec, len(c.VRFs))
	for k, v := range c.VRFs {
		out.VRFs[k] = v
	}
	out.ZoneProtections = make(map[string]ZoneProtection, len(c.ZoneProtections))
	for k, v := range c.ZoneProtections {
		v.AllowedSources = append([]string(nil), v.AllowedSources...)
		out.ZoneProtections[k] = v
	}
	if c.RBAC != nil {
		r := &RBACConfig{Enabled: c.RBAC.Enabled, DefaultRole: c.RBAC.DefaultRole, Users: map[string]string{}}
		for k, v := range c.RBAC.Users {
			r.Users[k] = v
		}
		out.RBAC = r
	}
	out.Auth = c.cloneAuth()
	out.SNMP = c.cloneSNMP()
	if c.Telemetry != nil {
		t := &TelemetryConfig{}
		if c.Telemetry.IPFIX != nil {
			v := *c.Telemetry.IPFIX
			t.IPFIX = &v
		}
		if c.Telemetry.Syslog != nil {
			v := *c.Telemetry.Syslog
			t.Syslog = &v
		}
		out.Telemetry = t
	}
	out.DNSResolved = make(map[string][]string, len(c.DNSResolved))
	for k, v := range c.DNSResolved {
		out.DNSResolved[k] = append([]string(nil), v...)
	}
	out.Applications = make(map[string]Application, len(c.Applications))
	for k, v := range c.Applications {
		out.Applications[k] = v
	}
	out.ApplicationSets = make(map[string]ApplicationSet, len(c.ApplicationSets))
	for k, v := range c.ApplicationSets {
		out.ApplicationSets[k] = ApplicationSet{Members: append([]string(nil), v.Members...)}
	}
	return out
}

// Key returns the stable identity of a policy rule.
func (p Policy) Key() string {
	return p.FromZone + "/" + p.ToZone + "/" + p.Name
}

// CommentKey is a compact identity safe for an nftables comment.
func (p Policy) CommentKey() string {
	return p.FromZone + "|" + p.ToZone + "|" + p.Name
}

// Mark returns the conntrack mark assigned to a permitted policy. It is
// derived from the rule identity so unchanged rules keep their mark when the
// rule list is edited or reordered.
func (p Policy) Mark() uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p.FromZone + "\x00" + p.ToZone + "\x00" + p.Name))
	// 24-bit range above the low 0x100 reserved values.
	return 0x100 + (h.Sum32() % 0xFFFF00)
}

var (
	identRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	ifaceRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./:-]*$`)
	ipsecNameRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// Validate checks configuration consistency and returns a descriptive error.
func (c Config) Validate() error {
	if c.SchemaVersion != 0 && c.SchemaVersion != 1 {
		return fmt.Errorf("unsupported configuration schema_version %d (want 1)", c.SchemaVersion)
	}
	if c.Hostname != "" && !identRe.MatchString(c.Hostname) {
		return fmt.Errorf("invalid hostname %q", c.Hostname)
	}
	zones := map[string]bool{}
	for _, z := range c.Zones {
		if !identRe.MatchString(z) {
			return fmt.Errorf("invalid zone name %q", z)
		}
		if z == LocalZone {
			return fmt.Errorf("zone name %q is reserved for the firewall itself", LocalZone)
		}
		if zones[z] {
			return fmt.Errorf("duplicate zone %q", z)
		}
		zones[z] = true
	}
	for iface, zone := range c.Interfaces {
		if !ifaceRe.MatchString(iface) {
			return fmt.Errorf("invalid interface name %q", iface)
		}
		if !zones[zone] {
			return fmt.Errorf("interface %q references undefined zone %q", iface, zone)
		}
	}
	if err := c.validateAdvanced(); err != nil {
		return err
	}
	if err := c.validateNetwork(); err != nil {
		return err
	}
	if err := c.validateBridgeDomains(); err != nil {
		return err
	}
	if err := c.validateInterfaceConfigs(); err != nil {
		return err
	}
	if err := c.validateZoneProtection(); err != nil {
		return err
	}
	if err := c.validateScreens(); err != nil {
		return err
	}
	if err := c.validateNATRuleSets(); err != nil {
		return err
	}
	if err := c.validateTelemetry(); err != nil {
		return err
	}
	if err := c.validateRBAC(); err != nil {
		return err
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateSNMP(); err != nil {
		return err
	}
	for name, entries := range c.AddressBooks {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid address-book name %q", name)
		}
		for _, entry := range entries {
			if err := validateCIDR(entry); err != nil {
				return fmt.Errorf("address-book %q: %v", name, err)
			}
		}
	}
	for name, app := range c.Applications {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid application name %q", name)
		}
		if err := validateProtocolPort("application "+fmt.Sprintf("%q", name), app.Protocol, app.DestinationPort); err != nil {
			return err
		}
	}
	for name, set := range c.ApplicationSets {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid application-set name %q", name)
		}
		if _, both := c.Applications[name]; both {
			return fmt.Errorf("name %q is defined as both application and application-set", name)
		}
		for _, member := range set.Members {
			if !identRe.MatchString(member) {
				return fmt.Errorf("application-set %q: invalid member %q", name, member)
			}
			if _, ok := c.Applications[member]; !ok && !IsBuiltinApplication(member) {
				return fmt.Errorf("application-set %q references undefined application %q", name, member)
			}
		}
	}
	if err := c.validateNATPools(); err != nil {
		return err
	}
	seenNAT := map[string]bool{}
	for i, n := range c.NATRules {
		where := fmt.Sprintf("nat rule %q (index %d)", n.Name, i)
		if n.RuleSet != "" {
			where = fmt.Sprintf("nat rule %q/%q (index %d)", n.RuleSet, n.Name, i)
		}
		if !identRe.MatchString(n.Name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		key := n.Name
		if n.RuleSet != "" {
			key = n.RuleSet + "/" + n.Name
		}
		if seenNAT[key] {
			return fmt.Errorf("duplicate nat rule %q", key)
		}
		seenNAT[key] = true
		if n.RuleSet != "" {
			kind := natRuleSetKindForRule(n.Kind)
			if _, ok := c.NATRuleSets[natRuleSetKey(kind, n.RuleSet)]; !ok {
				return fmt.Errorf("%s: references undefined rule-set %q", where, n.RuleSet)
			}
		}
		switch n.Kind {
		case "snat", "dnat", "twice", "hairpin":
			if !zones[n.FromZone] {
				return fmt.Errorf("%s: from-zone %q is undefined", where, n.FromZone)
			}
			if n.ToZone == LocalZone || !zones[n.ToZone] {
				return fmt.Errorf("%s: to-zone %q is undefined", where, n.ToZone)
			}
			if err := c.validateNATMatch(where, n); err != nil {
				return err
			}
			for _, app := range c.NATAppMatches(n) {
				if app.Protocol == "icmpv6" {
					return fmt.Errorf("%s: IPv6 protocols are not supported by IPv4 NAT", where)
				}
				if app.Protocol == "esp" {
					return fmt.Errorf("%s: ESP is not supported by NAT", where)
				}
			}
			if n.InternalZone != "" || n.ExternalZone != "" || n.InternalAddress != "" || n.ExternalAddress != "" {
				return fmt.Errorf("%s: %s does not accept static NAT fields", where, n.Kind)
			}
			switch n.Kind {
			case "snat":
				if n.TranslateSourcePool != "" {
					if n.TranslateSource != "" {
						return fmt.Errorf("%s: specify either translate source or source-pool, not both", where)
					}
					if _, ok := c.NATPools[n.TranslateSourcePool]; !ok {
						return fmt.Errorf("%s: references undefined nat pool %q", where, n.TranslateSourcePool)
					}
				} else if err := validateSingleIP(n.TranslateSource); err != nil {
					return fmt.Errorf("%s: translate source: %v", where, err)
				}
				if n.TranslateDestination != "" || n.TranslatePort != 0 {
					return fmt.Errorf("%s: snat does not accept destination translation", where)
				}
				if n.PortRangeStart != 0 || n.PortRangeEnd != 0 {
					if n.PortRangeStart < 1 || n.PortRangeStart > 65535 || n.PortRangeEnd < 1 || n.PortRangeEnd > 65535 {
						return fmt.Errorf("%s: port-range must be 1..65535", where)
					}
					if n.PortRangeStart > n.PortRangeEnd {
						return fmt.Errorf("%s: port-range start must be <= end", where)
					}
				}
			case "dnat":
				if n.TranslateDestination != "" && n.TranslateDestinationPool != "" {
					return fmt.Errorf("%s: specify either translate destination or destination pool, not both", where)
				}
				if n.TranslateDestinationPool != "" {
					pool, ok := c.NATPools[n.TranslateDestinationPool]
					if !ok {
						return fmt.Errorf("%s: references undefined nat destination pool %q", where, n.TranslateDestinationPool)
					}
					if len(pool.Addresses) == 0 {
						return fmt.Errorf("%s: nat destination pool %q is empty", where, n.TranslateDestinationPool)
					}
				} else if err := validateSingleIP(n.TranslateDestination); err != nil {
					return fmt.Errorf("%s: translate destination: %v", where, err)
				}
				if n.TranslateSource != "" || n.TranslateSourcePool != "" || n.PortRangeStart != 0 || n.PortRangeEnd != 0 {
					return fmt.Errorf("%s: dnat does not accept source translation or port-range", where)
				}
				if n.TranslatePort != 0 && (n.TranslatePort < 1 || n.TranslatePort > 65535) {
					return fmt.Errorf("%s: translate-port must be 1..65535", where)
				}
			case "twice", "hairpin":
				if n.TranslateSourcePool != "" {
					return fmt.Errorf("%s: %s does not accept source-pool (use translate source)", where, n.Kind)
				}
				if err := validateSingleIP(n.TranslateSource); err != nil {
					return fmt.Errorf("%s: translate source: %v", where, err)
				}
				if err := validateSingleIP(n.TranslateDestination); err != nil {
					return fmt.Errorf("%s: translate destination: %v", where, err)
				}
				if n.TranslatePort != 0 && (n.TranslatePort < 1 || n.TranslatePort > 65535) {
					return fmt.Errorf("%s: translate-port must be 1..65535", where)
				}
				if n.PortRangeStart != 0 || n.PortRangeEnd != 0 {
					if n.PortRangeStart < 1 || n.PortRangeStart > 65535 || n.PortRangeEnd < 1 || n.PortRangeEnd > 65535 || n.PortRangeStart > n.PortRangeEnd {
						return fmt.Errorf("%s: port-range must be 1..65535 with start <= end", where)
					}
				}
			}
		case "static":
			if n.FromZone != "" || n.ToZone != "" || n.Protocol != "" || n.DestinationPort != 0 ||
				n.Application != "" || n.SourceAddress != "" || n.SourceAddressBook != "" ||
				n.DestinationAddress != "" || n.DestinationAddressBook != "" ||
				n.TranslateSource != "" || n.TranslateSourcePool != "" || n.TranslateDestination != "" || n.TranslatePort != 0 ||
				n.PortRangeStart != 0 || n.PortRangeEnd != 0 {
				return fmt.Errorf("%s: static nat does not accept match or translate fields", where)
			}
			if n.InternalZone == "" && n.RuleSet != "" {
				return fmt.Errorf("%s: static rule-set requires to zone or internal-zone", where)
			}
			if !zones[n.InternalZone] || n.InternalZone == LocalZone {
				return fmt.Errorf("%s: internal-zone %q is undefined", where, n.InternalZone)
			}
			if !zones[n.ExternalZone] || n.ExternalZone == LocalZone {
				return fmt.Errorf("%s: external-zone %q is undefined", where, n.ExternalZone)
			}
			if err := validateSingleIP(n.InternalAddress); err != nil {
				return fmt.Errorf("%s: internal-address: %v", where, err)
			}
			if err := validateSingleIP(n.ExternalAddress); err != nil {
				return fmt.Errorf("%s: external-address: %v", where, err)
			}
		default:
			return fmt.Errorf("%s: unsupported nat type %q (want snat, dnat, static, twice or hairpin)", where, n.Kind)
		}
	}
	if err := c.validateIPsecProfiles(); err != nil {
		return err
	}
	if err := c.validateIKEIPsecHierarchy(); err != nil {
		return err
	}
	if err := c.validateIKERemoteAccess(); err != nil {
		return err
	}
	if err := c.validateWireGuard(); err != nil {
		return err
	}
	if err := c.validateNAT64(); err != nil {
		return err
	}
	if err := c.validateNPTv6(); err != nil {
		return err
	}
	if err := c.validateCGNAT(); err != nil {
		return err
	}
	seenKeys := map[string]bool{}
	seenMarks := map[uint32]string{}
	for i, p := range c.Policies {
		where := fmt.Sprintf("policy %q (index %d)", p.Key(), i)
		if !identRe.MatchString(p.Name) || !identRe.MatchString(p.FromZone) || !identRe.MatchString(p.ToZone) {
			return fmt.Errorf("%s: invalid name or zone identifier", where)
		}
		if !zones[p.FromZone] {
			return fmt.Errorf("%s: from-zone %q is undefined", where, p.FromZone)
		}
		if p.ToZone != LocalZone && !zones[p.ToZone] {
			return fmt.Errorf("%s: to-zone %q is undefined", where, p.ToZone)
		}
		if p.FromZone == LocalZone {
			return fmt.Errorf("%s: from-zone %q is not supported", where, LocalZone)
		}
		if seenKeys[p.Key()] {
			return fmt.Errorf("duplicate policy %q", p.Key())
		}
		seenKeys[p.Key()] = true
		if p.Application != "" {
			if p.Protocol != "" || p.DestinationPort != 0 {
				return fmt.Errorf("%s: application cannot be combined with protocol/destination-port", where)
			}
			_, isApp := c.Applications[p.Application]
			_, isSet := c.ApplicationSets[p.Application]
			if !isApp && !isSet && !IsBuiltinApplication(p.Application) {
				return fmt.Errorf("%s: references undefined application or application-set %q", where, p.Application)
			}
		} else {
			if err := validateProtocolPort(where, p.Protocol, p.DestinationPort); err != nil {
				return err
			}
		}
		if p.SourceAddress != "" && p.SourceAddressBook != "" {
			return fmt.Errorf("%s: specify either source-address or source-address-book, not both", where)
		}
		if p.DestinationAddress != "" && p.DestinationAddressBook != "" {
			return fmt.Errorf("%s: specify either destination-address or destination-address-book, not both", where)
		}
		if p.SourceAddress != "" {
			if err := validateCIDR(p.SourceAddress); err != nil {
				return fmt.Errorf("%s: source-address: %v", where, err)
			}
		}
		if p.SourceAddressBook != "" {
			if !identRe.MatchString(p.SourceAddressBook) {
				return fmt.Errorf("%s: invalid source-address-book name %q", where, p.SourceAddressBook)
			}
			if _, ok := c.AddressBooks[p.SourceAddressBook]; !ok {
				return fmt.Errorf("%s: references undefined address-book %q", where, p.SourceAddressBook)
			}
		}
		if p.DestinationAddress != "" {
			if err := validateCIDR(p.DestinationAddress); err != nil {
				return fmt.Errorf("%s: destination-address: %v", where, err)
			}
		}
		if p.DestinationAddressBook != "" {
			if !identRe.MatchString(p.DestinationAddressBook) {
				return fmt.Errorf("%s: invalid destination-address-book name %q", where, p.DestinationAddressBook)
			}
			if _, ok := c.AddressBooks[p.DestinationAddressBook]; !ok {
				return fmt.Errorf("%s: references undefined address-book %q", where, p.DestinationAddressBook)
			}
		}
		if p.Action != "permit" && p.Action != "deny" {
			return fmt.Errorf("%s: unsupported action %q (want permit or deny)", where, p.Action)
		}
		if p.Inspect && p.Action != "permit" {
			return fmt.Errorf("%s: inspect is only valid on permit policies", where)
		}
		if p.Action == "permit" {
			m := p.Mark()
			if other, ok := seenMarks[m]; ok {
				return fmt.Errorf("%s: conntrack mark collision with policy %q", where, other)
			}
			seenMarks[m] = p.Key()
		}
	}
	if c.Management != nil {
		for _, src := range c.Management.AllowedSources {
			if err := validateCIDR(src); err != nil {
				return fmt.Errorf("management allowed-source: %v", err)
			}
		}
	}
	if err := validateSuricataConfig(c.Suricata); err != nil {
		return err
	}
	if err := c.validatePolicyTests(); err != nil {
		return err
	}
	if err := c.validateFlowTraceOptions(); err != nil {
		return err
	}
	if err := c.validateServices(); err != nil {
		return err
	}
	if err := c.validateQoS(); err != nil {
		return err
	}
	if err := c.validatePKI(); err != nil {
		return err
	}
	if err := c.validateThreatFeeds(); err != nil {
		return err
	}
	if err := c.validateRouting(); err != nil {
		return err
	}
	if err := c.validateRoutingSyntax(); err != nil {
		return err
	}
	if c.Flow.SessionLimit <= 0 {
		return fmt.Errorf("flow session-limit must be positive")
	}
	if c.Flow.TCPEstablished <= 0 || c.Flow.TCPUnreplied <= 0 || c.Flow.UDPTimeout <= 0 || c.Flow.ICMPTimeout <= 0 {
		return fmt.Errorf("flow timeouts must be positive")
	}
	return nil
}

func (c Config) validateNATMatch(where string, n NATRule) error {
	if n.Application != "" {
		if n.Protocol != "" || n.DestinationPort != 0 {
			return fmt.Errorf("%s: application cannot be combined with protocol/destination-port", where)
		}
		_, isApp := c.Applications[n.Application]
		_, isSet := c.ApplicationSets[n.Application]
		if !isApp && !isSet && !IsBuiltinApplication(n.Application) {
			return fmt.Errorf("%s: references undefined application or application-set %q", where, n.Application)
		}
	} else {
		if !(n.RuleSet != "" && n.Protocol == "any" && n.DestinationPort != 0) {
			if err := validateProtocolPort(where, n.Protocol, n.DestinationPort); err != nil {
				return err
			}
		}
	}
	if n.SourceAddress != "" && n.SourceAddressBook != "" {
		return fmt.Errorf("%s: specify either source-address or source-address-book, not both", where)
	}
	if n.DestinationAddress != "" && n.DestinationAddressBook != "" {
		return fmt.Errorf("%s: specify either destination-address or destination-address-book, not both", where)
	}
	if n.SourceAddress != "" {
		if err := validateCIDR(n.SourceAddress); err != nil {
			return fmt.Errorf("%s: source-address: %v", where, err)
		}
	}
	if n.SourceAddressBook != "" {
		if _, ok := c.AddressBooks[n.SourceAddressBook]; !ok {
			return fmt.Errorf("%s: references undefined address-book %q", where, n.SourceAddressBook)
		}
	}
	if n.DestinationAddress != "" {
		if err := validateCIDR(n.DestinationAddress); err != nil {
			return fmt.Errorf("%s: destination-address: %v", where, err)
		}
	}
	if n.DestinationAddressBook != "" {
		if _, ok := c.AddressBooks[n.DestinationAddressBook]; !ok {
			return fmt.Errorf("%s: references undefined address-book %q", where, n.DestinationAddressBook)
		}
	}
	return nil
}

func validateIPv4CIDR(s string) error {
	ip, _, err := net.ParseCIDR(s)
	if err != nil {
		return fmt.Errorf("invalid IPv4 CIDR %q", s)
	}
	if ip.To4() == nil {
		return fmt.Errorf("IPv4 CIDR required, got %q", s)
	}
	return nil
}

// IPsecProtocolNumber maps a configured protocol name to the IKEv2 traffic
// selector protocol number (0 means any).
func IPsecProtocolNumber(name string) (uint8, error) {
	return ipsecProtocolNumber(name)
}

func ipsecProtocolNumber(name string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "any":
		return 0, nil
	case "icmp":
		return 1, nil
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	default:
		return 0, fmt.Errorf("unsupported ipsec protocol %q (want any, tcp, udp or icmp)", name)
	}
}

func validateSingleIP(s string) error {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", s)
	}
	return nil
}

func normalizeIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return s
}

func validateProtocolPort(where, protocol string, port int) error {
	switch protocol {
	case "tcp", "udp":
		if port < 1 || port > 65535 {
			return fmt.Errorf("%s: destination-port must be 1..65535 for %s", where, protocol)
		}
	case "icmp", "icmpv6", "esp":
		if port != 0 {
			return fmt.Errorf("%s: destination-port is not valid for %s", where, protocol)
		}
	case "any":
		if port != 0 {
			return fmt.Errorf("%s: destination-port requires tcp or udp", where)
		}
	default:
		return fmt.Errorf("%s: unsupported protocol %q (want tcp, udp, icmp, icmpv6, esp or any)", where, protocol)
	}
	return nil
}

func validateCIDR(s string) error {
	if ip := net.ParseIP(s); ip != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(s); err != nil {
		return fmt.Errorf("invalid IP address or CIDR %q", s)
	}
	return nil
}

func normalizeCIDR(s string) string {
	if s == "" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32"
		}
		return ip.String() + "/128"
	}
	return s
}

// Normalize canonicalizes CIDR fields and de-duplicates zones.
func (c *Config) Normalize() {
	for name, addr := range c.NamedAddresses {
		addr.Addresses = normalizeAndDedupeCIDRs(addr.Addresses)
		seen := map[string]bool{}
		var dns []string
		for _, d := range addr.DNSNames {
			n := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
			if n != "" && !seen[n] {
				seen[n] = true
				dns = append(dns, n)
			}
		}
		sort.Strings(dns)
		addr.DNSNames = dns
		c.NamedAddresses[name] = addr
	}
	for name, set := range c.AddressSets {
		seen := map[string]bool{}
		var members []string
		for _, m := range set.Members {
			if m != "" && !seen[m] {
				seen[m] = true
				members = append(members, m)
			}
		}
		sort.Strings(members)
		c.AddressSets[name] = AddressSet{Members: members}
	}
	for name, sch := range c.Schedules {
		seen := map[string]bool{}
		var days []string
		for _, d := range sch.Days {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !seen[d] {
				seen[d] = true
				days = append(days, d)
			}
		}
		sort.Strings(days)
		sch.Days = days
		c.Schedules[name] = sch
	}
	for name, bond := range c.Bonds {
		bond.Mode = strings.ToLower(strings.TrimSpace(bond.Mode))
		if bond.Mode == "" {
			bond.Mode = "active"
		}
		bond.Members = normalizeUniqueStrings(bond.Members)
		c.Bonds[name] = bond
	}
	for zone, p := range c.ZoneProtections {
		var sources []string
		seen := map[string]bool{}
		for _, src := range p.AllowedSources {
			if isAddressLiteral(src) {
				src = normalizeCIDR(src)
			}
			if src != "" && !seen[src] {
				seen[src] = true
				sources = append(sources, src)
			}
		}
		sort.Strings(sources)
		p.AllowedSources = sources
		if p.SessionRate > 0 && p.SessionBurst == 0 {
			p.SessionBurst = p.SessionRate
		}
		if p.PacketRate > 0 && p.PacketBurst == 0 {
			p.PacketBurst = p.PacketRate
		}
		c.ZoneProtections[zone] = p
	}
	c.normalizeInterfaceConfigs()
	c.normalizeBridgeDomains()
	c.NormalizeTelemetry()
	c.NormalizeRBAC()
	c.normalizeAuth()
	c.normalizeSNMP()
	for i := range c.Policies {
		c.Policies[i].SourceAddress = normalizeCIDR(c.Policies[i].SourceAddress)
		c.Policies[i].DestinationAddress = normalizeCIDR(c.Policies[i].DestinationAddress)
		c.Policies[i].SourceAddressRefs = normalizeUniqueStrings(c.Policies[i].SourceAddressRefs)
		c.Policies[i].DestinationAddressRefs = normalizeUniqueStrings(c.Policies[i].DestinationAddressRefs)
	}
	for name, pool := range c.NATPools {
		pool.Addresses = normalizeUniqueStrings(pool.Addresses)
		c.NATPools[name] = pool
	}
	for i := range c.NATRules {
		n := &c.NATRules[i]
		n.SourceAddress = normalizeCIDR(n.SourceAddress)
		n.DestinationAddress = normalizeCIDR(n.DestinationAddress)
		n.TranslateSource = normalizeIP(n.TranslateSource)
		n.TranslateDestination = normalizeIP(n.TranslateDestination)
		n.InternalAddress = normalizeIP(n.InternalAddress)
		n.ExternalAddress = normalizeIP(n.ExternalAddress)
	}
	c.normalizeNATRuleSets()
	c.normalizeScreens()
	c.normalizeIPsecProfiles()
	c.normalizeWireGuard()
	c.normalizeTransition()
	c.normalizeIKEIPsecHierarchy()
	normalizeSuricataConfig(&c.Suricata)
	c.normalizeThreatFeeds()
	c.normalizePolicyTests()
	c.normalizeServices()
	c.normalizeFlowTraceOptions()
	c.normalizeQoS()
	c.normalizePKI()
	c.normalizeRouting()
	c.normalizeRoutingSyntax()
	for name, entries := range c.AddressBooks {
		seen := map[string]bool{}
		out := make([]string, 0, len(entries))
		for _, entry := range entries {
			norm := normalizeCIDR(entry)
			if validateCIDR(norm) != nil {
				norm = entry
			}
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
		sort.Strings(out)
		c.AddressBooks[name] = out
	}
	for name, set := range c.ApplicationSets {
		seen := map[string]bool{}
		out := make([]string, 0, len(set.Members))
		for _, member := range set.Members {
			if !seen[member] {
				seen[member] = true
				out = append(out, member)
			}
		}
		sort.Strings(out)
		c.ApplicationSets[name] = ApplicationSet{Members: out}
	}
	if c.Management != nil {
		seen := map[string]bool{}
		out := make([]string, 0, len(c.Management.AllowedSources))
		for _, src := range c.Management.AllowedSources {
			norm := normalizeCIDR(src)
			if validateCIDR(norm) != nil {
				norm = src
			}
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
		sort.Strings(out)
		if len(out) == 0 {
			c.Management = nil
		} else {
			c.Management.AllowedSources = out
		}
	}
	sort.Slice(c.IPsecProfiles, func(i, j int) bool { return c.IPsecProfiles[i].Name < c.IPsecProfiles[j].Name })
	seen := map[string]bool{}
	zones := make([]string, 0, len(c.Zones))
	for _, z := range c.Zones {
		if !seen[z] {
			seen[z] = true
			zones = append(zones, z)
		}
	}
	c.Zones = zones
}

// PermitMarks returns the set of conntrack marks for permit policies.
func (c Config) PermitMarks() map[uint32]Policy {
	out := map[uint32]Policy{}
	for _, p := range c.Policies {
		if !p.Inactive && p.Action == "permit" {
			out[p.Mark()] = p
		}
	}
	return out
}

// ZoneInterfaces returns interfaces grouped by zone.
func (c Config) ZoneInterfaces() map[string][]string {
	out := map[string][]string{}
	for iface, zone := range c.Interfaces {
		out[zone] = append(out[zone], iface)
	}
	for z := range out {
		sort.Strings(out[z])
	}
	return out
}

// MarshalJSON is standard JSON; Load/Save helpers use indented JSON.

// ParseFile parses a persisted JSON configuration.
func Parse(data []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parse configuration: %w", err)
	}
	c.EnsureDefaults()
	c.Normalize()
	return c, nil
}

// MarshalLegacy returns indented JSON in the pre-v0.9 layout without the
// suricata section, used to verify checksums of older backup bundles.
func (c Config) MarshalLegacy(schemaVersion int) ([]byte, error) {
	c.EnsureDefaults()
	type legacyConfig struct {
		SchemaVersion   int                       `json:"schema_version,omitempty"`
		Hostname        string                    `json:"hostname,omitempty"`
		AddressBooks    map[string][]string       `json:"address_books,omitempty"`
		Applications    map[string]Application    `json:"applications,omitempty"`
		ApplicationSets map[string]ApplicationSet `json:"application_sets,omitempty"`
		Zones           []string                  `json:"zones,omitempty"`
		Interfaces      map[string]string         `json:"interfaces,omitempty"`
		NATRules        []NATRule                 `json:"nat_rules,omitempty"`
		NATPools        map[string]NATPool        `json:"nat_pools,omitempty"`
		IPsecProfiles   []IPsecProfile            `json:"ipsec_profiles,omitempty"`
		Policies        []Policy                  `json:"policies,omitempty"`
		Flow            Flow                      `json:"flow"`
	}
	lc := legacyConfig{
		SchemaVersion: schemaVersion, Hostname: c.Hostname, AddressBooks: c.AddressBooks,
		Applications: c.Applications, ApplicationSets: c.ApplicationSets, Zones: c.Zones,
		Interfaces: c.Interfaces, NATRules: c.NATRules, IPsecProfiles: c.IPsecProfiles,
		Policies: c.Policies, Flow: c.Flow,
	}
	b, err := json.MarshalIndent(lc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Marshal returns indented JSON for persistence.
func (c Config) Marshal() ([]byte, error) {
	c.EnsureDefaults()
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Set applies a candidate edit command (without the leading "set").
func (c *Config) Set(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete set command")
	}
	normalized, err := schema.NormalizeCommand(args, false)
	if err != nil {
		return fmt.Errorf("set: %v", err)
	}
	args = normalized
	target, err := resolveKeyword(args[0],
		"security", "applications", "system", "zone", "interface", "interfaces", "flow",
		"address-book", "application", "application-set", "ipsec", "suricata",
		"threat-feed", "management", "policy", "nat", "vrf", "telemetry", "routing",
		"routing-options", "protocols", "policy-options", "routing-instances", "bridge-domain", "class-of-service")
	if err != nil {
		return fmt.Errorf("set: %v", err)
	}
	switch target {
	case "security":
		return c.setSecurity(args[1:])
	case "applications":
		return c.setApplications(args[1:])
	case "interfaces":
		return c.setInterfaces(args[1:])
	case "vrf":
		return c.setVRF(args[1:])
	case "telemetry":
		return c.setTelemetry(args[1:])
	case "routing":
		return c.setRouting(args[1:])
	case "routing-options":
		return c.setRoutingOptions(args[1:])
	case "protocols":
		return c.setProtocols(args[1:])
	case "policy-options":
		return c.setPolicyOptions(args[1:])
	case "routing-instances":
		return c.setRoutingInstances(args[1:])
	case "bridge-domain":
		return c.setBridgeDomain(args[1:])
	case "class-of-service":
		return c.setClassOfService(args[1:])
	case "system":
		if len(args) >= 2 {
			kw, err := resolveKeyword(args[1], "hostname", "rbac", "auth", "snmp", "services")
			if err == nil && kw == "rbac" {
				return c.setSystemRBAC(args[2:])
			}
			if err == nil && kw == "auth" {
				return c.setSystemAuth(args[2:])
			}
			if err == nil && kw == "snmp" {
				return c.setSystemSNMP(args[2:])
			}
			if err == nil && kw == "services" {
				return c.setSystemServices(args[2:])
			}
			if len(args) == 3 && kw == "hostname" {
				c.Hostname = args[2]
				return nil
			}
		}
		return fmt.Errorf("usage: set system hostname <name> | rbac ... | auth ... | snmp ... | services ...")
	case "zone":
		if len(args) != 2 {
			return fmt.Errorf("usage: set zone <zone>")
		}
		for _, z := range c.Zones {
			if z == args[1] {
				return nil
			}
		}
		c.Zones = append(c.Zones, args[1])
		return nil
	case "interface":
		if len(args) != 4 {
			return fmt.Errorf("usage: set interface <iface> zone <zone>")
		}
		if kw, err := resolveKeyword(args[2], "zone"); err != nil || kw != "zone" {
			return fmt.Errorf("usage: set interface <iface> zone <zone>")
		}
		if c.Interfaces == nil {
			c.Interfaces = map[string]string{}
		}
		c.Interfaces[args[1]] = args[3]
		return nil
	case "flow":
		if len(args) == 3 {
			if kw, err := resolveKeyword(args[1], "session-limit"); err == nil && kw == "session-limit" {
				n, err := strconv.Atoi(args[2])
				if err != nil {
					return fmt.Errorf("session-limit must be an integer")
				}
				c.Flow.SessionLimit = n
				return nil
			}
		}
		if len(args) == 4 {
			if kw, err := resolveKeyword(args[1], "timeout"); err == nil && kw == "timeout" {
				n, err := strconv.Atoi(args[3])
				if err != nil {
					return fmt.Errorf("timeout must be an integer")
				}
				timeout, err := resolveKeyword(args[2], "tcp-established", "tcp-unreplied", "udp", "icmp")
				if err != nil {
					return fmt.Errorf("timeout: %v", err)
				}
				switch timeout {
				case "tcp-established":
					c.Flow.TCPEstablished = n
				case "tcp-unreplied":
					c.Flow.TCPUnreplied = n
				case "udp":
					c.Flow.UDPTimeout = n
				case "icmp":
					c.Flow.ICMPTimeout = n
				}
				return nil
			}
		}
		if len(args) >= 3 {
			if kw, err := resolveKeyword(args[1], "traceoptions"); err == nil && kw == "traceoptions" {
				return c.setFlowTraceOptions(args[2:])
			}
		}
		return fmt.Errorf("usage: set flow session-limit <n> | set flow timeout <name> <seconds> | set flow traceoptions ...")
	case "address-book":
		if len(args) != 4 {
			return fmt.Errorf("usage: set address-book <name> address <ip-or-cidr>")
		}
		if kw, err := resolveKeyword(args[2], "address"); err != nil || kw != "address" {
			return fmt.Errorf("usage: set address-book <name> address <ip-or-cidr>")
		}
		if c.AddressBooks == nil {
			c.AddressBooks = map[string][]string{}
		}
		entry := normalizeCIDR(args[3])
		if validateCIDR(entry) != nil {
			entry = args[3]
		}
		for _, existing := range c.AddressBooks[args[1]] {
			if normalizeCIDR(existing) == entry {
				return nil
			}
		}
		c.AddressBooks[args[1]] = append(c.AddressBooks[args[1]], entry)
		sort.Strings(c.AddressBooks[args[1]])
		return nil
	case "application":
		if len(args) < 4 {
			return fmt.Errorf("usage: set application <name> protocol <tcp|udp|icmp|any> [destination-port <port>]")
		}
		if kw, err := resolveKeyword(args[2], "protocol"); err != nil || kw != "protocol" {
			return fmt.Errorf("usage: set application <name> protocol <tcp|udp|icmp|any> [destination-port <port>]")
		}
		proto, err := resolveProtocol(args[3])
		if err != nil {
			return err
		}
		app := Application{Protocol: proto}
		if len(args) == 6 {
			if kw, err := resolveKeyword(args[4], "destination-port", "port"); err == nil && (kw == "destination-port" || kw == "port") {
				n, err := strconv.Atoi(args[5])
				if err != nil {
					return fmt.Errorf("destination-port must be an integer")
				}
				app.DestinationPort = n
			} else {
				return fmt.Errorf("usage: set application <name> protocol <tcp|udp|icmp|any> [destination-port <port>]")
			}
		} else if len(args) != 4 {
			return fmt.Errorf("usage: set application <name> protocol <tcp|udp|icmp|any> [destination-port <port>]")
		}
		if c.Applications == nil {
			c.Applications = map[string]Application{}
		}
		c.Applications[args[1]] = app
		return nil
	case "application-set":
		if len(args) != 4 {
			return fmt.Errorf("usage: set application-set <name> application <application-name>")
		}
		if kw, err := resolveKeyword(args[2], "application"); err != nil || kw != "application" {
			return fmt.Errorf("usage: set application-set <name> application <application-name>")
		}
		if c.ApplicationSets == nil {
			c.ApplicationSets = map[string]ApplicationSet{}
		}
		set := c.ApplicationSets[args[1]]
		for _, m := range set.Members {
			if m == args[3] {
				return nil
			}
		}
		set.Members = append(set.Members, args[3])
		sort.Strings(set.Members)
		c.ApplicationSets[args[1]] = set
		return nil
	case "ipsec":
		return c.setIPsec(args[1:])
	case "suricata":
		return c.setSuricata(args[1:])
	case "threat-feed":
		return c.setThreatFeed(args[1:])
	case "management":
		return c.setManagement(args[1:])
	case "policy":
		return c.setPolicy(args[1:])
	case "nat":
		return c.setNAT(args[1:])
	default:
		return fmt.Errorf("unknown set target %q", args[0])
	}
}

func (c *Config) setManagement(args []string) error {
	if len(args) != 2 || args[0] != "allowed-source" {
		return fmt.Errorf("usage: set management allowed-source <ip-or-cidr>")
	}
	if validateCIDR(args[1]) != nil {
		return fmt.Errorf("invalid management allowed-source %q", args[1])
	}
	if c.Management == nil {
		c.Management = &ManagementConfig{}
	}
	entry := normalizeCIDR(args[1])
	for _, existing := range c.Management.AllowedSources {
		if normalizeCIDR(existing) == entry {
			return nil
		}
	}
	c.Management.AllowedSources = append(c.Management.AllowedSources, entry)
	sort.Strings(c.Management.AllowedSources)
	return nil
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "on", "yes", "1":
		return true, nil
	case "false", "off", "no", "0":
		return false, nil
	default:
		return false, fmt.Errorf("expected true/false (or on/off), got %q", s)
	}
}

func (c *Config) setSuricata(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: set suricata <enabled|eve-log|block-alerts|block-timeout|mode|failure-policy|inspection-timeout|verdict-socket|verdict-command> <value>")
	}
	switch args[0] {
	case "enabled":
		v, err := parseOnOff(args[1])
		if err != nil {
			return err
		}
		c.Suricata.Enabled = v
	case "eve-log":
		c.Suricata.EveLog = args[1]
	case "block-alerts":
		v, err := parseOnOff(args[1])
		if err != nil {
			return err
		}
		c.Suricata.BlockAlerts = v
	case "block-timeout":
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("block-timeout must be an integer")
		}
		c.Suricata.BlockTimeout = n
	case "mode":
		m := strings.ToLower(strings.TrimSpace(args[1]))
		switch m {
		case "ids", "detect", "alert":
			c.Suricata.Mode = SuricataModeIDS
		case "ips", "prevent", "reactive":
			c.Suricata.Mode = SuricataModeIPS
		case "inline", "sync", "synchronous", "inline-ips":
			c.Suricata.Mode = SuricataModeInline
		default:
			return fmt.Errorf("suricata mode must be ids, ips or inline")
		}
	case "inspection-timeout":
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("inspection-timeout must be an integer")
		}
		c.Suricata.InspectionTimeout = n
	case "verdict-socket":
		c.Suricata.VerdictSocket = args[1]
	case "verdict-command":
		c.Suricata.VerdictCommand = args[1]
	case "failure-policy", "fail-policy":
		p := strings.ToLower(strings.TrimSpace(args[1]))
		switch p {
		case "pass", "fail-open", "open":
			c.Suricata.FailurePolicy = SuricataFailurePass
		case "drop", "fail-closed", "closed":
			c.Suricata.FailurePolicy = SuricataFailureDrop
		default:
			return fmt.Errorf("suricata failure-policy must be pass or drop")
		}
	default:
		return fmt.Errorf("unknown suricata keyword %q", args[0])
	}
	return nil
}

func (c *Config) setIPsec(args []string) error {
	if len(args) >= 1 && args[0] == "local-key" {
		if len(args) != 2 {
			return fmt.Errorf("usage: set ipsec local-key <private-key-file>")
		}
		c.IPsecLocalKey = args[1]
		return nil
	}
	if len(args) < 3 || args[0] != "profile" {
		return fmt.Errorf("usage: set ipsec local-key <file> | set ipsec profile <name> zone <zone> interface <vpp-if> local-address <ip> remote-address <ip> local-subnet <cidr> remote-subnet <cidr> (pre-shared-key <key> | auth-method rsa-sig certificate <peer-cert>) [initiator] [local-id <id>] [remote-id <id>] [protocol <any|tcp|udp|icmp>] [port-range <a-b>] [udp-encap] [nat-traversal true|false]")
	}
	p := IPsecProfile{Name: args[1], Protocol: "any", PortRangeStart: 0, PortRangeEnd: 65535}
	existingIdx := -1
	for idx := range c.IPsecProfiles {
		if c.IPsecProfiles[idx].Name == args[1] {
			p = c.IPsecProfiles[idx]
			existingIdx = idx
			break
		}
	}
	var localSubnets, remoteSubnets []string
	i := 2
	for i < len(args) {
		key := args[i]
		switch key {
		case "initiator":
			p.Initiator = true
			i++
			continue
		case "udp-encap", "encap-udp":
			p.UDPEncapsulation = true
			i++
			continue
		case "disable-natt", "no-nat-t":
			p.DisableNATTraversal = true
			i++
			continue
		}
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %q", key)
		}
		val := args[i+1]
		i += 2
		switch key {
		case "zone":
			p.Zone = val
		case "interface", "source-interface":
			p.Interface = val
		case "local-address":
			p.LocalAddress = val
		case "remote-address":
			p.RemoteAddress = val
		case "local-id":
			p.LocalID = val
		case "remote-id":
			p.RemoteID = val
		case "local-subnet", "local-traffic-selector":
			localSubnets = append(localSubnets, val)
		case "remote-subnet", "remote-traffic-selector":
			remoteSubnets = append(remoteSubnets, val)
		case "pre-shared-key", "psk":
			p.PreSharedKey = val
		case "auth-method", "authentication", "auth":
			switch strings.ToLower(val) {
			case "psk", "pre-shared-key", "shared-key-mic":
				p.AuthMethod = "psk"
			case "rsa-sig", "certificate", "cert", "digital-signature":
				p.AuthMethod = "rsa-sig"
			default:
				return fmt.Errorf("unsupported auth-method %q (want psk or rsa-sig)", val)
			}
		case "certificate", "cert-file", "peer-cert":
			p.CertificateFile = val
		case "local-key", "local-cert":
			c.IPsecLocalKey = val
		case "nat-traversal", "nat-t":
			switch strings.ToLower(val) {
			case "true", "yes", "on", "enable", "enabled":
				p.DisableNATTraversal = false
			case "false", "no", "off", "disable", "disabled":
				p.DisableNATTraversal = true
			default:
				return fmt.Errorf("nat-traversal must be true or false")
			}
		case "protocol":
			p.Protocol = val
		case "port-range":
			parts := strings.Split(val, "-")
			if len(parts) != 2 {
				return fmt.Errorf("port-range must be <start>-<end>")
			}
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil {
				return fmt.Errorf("port-range must be <start>-<end>")
			}
			p.PortRangeStart, p.PortRangeEnd = start, end
		default:
			return fmt.Errorf("unknown ipsec keyword %q", key)
		}
	}
	if len(localSubnets) != len(remoteSubnets) {
		return fmt.Errorf("each local-subnet requires a matching remote-subnet")
	}
	if len(localSubnets) == 1 {
		p.TrafficSelectors = nil
		p.LocalTrafficSelector = localSubnets[0]
		p.RemoteTrafficSelector = remoteSubnets[0]
	} else if len(localSubnets) > 1 {
		p.TrafficSelectors = nil
		for idx := range localSubnets {
			p.TrafficSelectors = append(p.TrafficSelectors, IPsecTrafficSelector{Local: localSubnets[idx], Remote: remoteSubnets[idx]})
		}
		p.LocalTrafficSelector = localSubnets[0]
		p.RemoteTrafficSelector = remoteSubnets[0]
	}
	if p.AuthMethod == "" && p.CertificateFile != "" && p.PreSharedKey == "" {
		p.AuthMethod = "rsa-sig"
	}
	if existingIdx >= 0 {
		c.IPsecProfiles[existingIdx] = p
		return nil
	}
	c.IPsecProfiles = append(c.IPsecProfiles, p)
	return nil
}

func (c *Config) setNAT(args []string) error {
	// nat <snat|dnat|static|twice|hairpin|pool> <name> ...
	if len(args) >= 1 && args[0] == "pool" {
		return c.setNATPool(args[1:])
	}
	if len(args) >= 2 && (args[0] == "source" || args[0] == "destination") {
		if args[1] == "pool" {
			return c.setNATPool(args[2:])
		}
		if args[1] == "rule-set" {
			return c.setNATRuleSetCommand(args[0], args[1:])
		}
	}
	if len(args) >= 2 && args[0] == "static" && args[1] == "rule-set" {
		return c.setNATRuleSetCommand("static", args[1:])
	}
	if len(args) < 3 {
		return fmt.Errorf("usage: set nat <snat|dnat|static|twice|hairpin> <name> ... | set security nat pool <name> address <ip>")
	}
	n := NATRule{Kind: args[0], Name: args[1]}
	existingIdx := -1
	for idx := range c.NATRules {
		if c.NATRules[idx].Name == args[1] {
			n = c.NATRules[idx]
			n.Kind = args[0]
			existingIdx = idx
			break
		}
	}
	i := 2
	for i < len(args) {
		key := args[i]
		if key == "match" {
			i++
			continue
		}
		if key == "translate" {
			if i+2 >= len(args) {
				return fmt.Errorf("usage: translate source|destination <ip>")
			}
			what, val := args[i+1], args[i+2]
			switch what {
			case "source":
				n.TranslateSource = val
				n.TranslateSourcePool = ""
			case "source-pool":
				n.TranslateSourcePool = val
				n.TranslateSource = ""
			case "destination":
				n.TranslateDestination = val
			default:
				return fmt.Errorf("translate expects source, source-pool or destination, got %q", what)
			}
			i += 3
			continue
		}
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %q", key)
		}
		val := args[i+1]
		i += 2
		switch key {
		case "from-zone", "from":
			n.FromZone = val
		case "to-zone", "to":
			n.ToZone = val
		case "source-address", "source":
			if isAddressLiteral(val) {
				n.SourceAddress = val
				n.SourceAddressBook = ""
			} else {
				n.SourceAddressBook = val
				n.SourceAddress = ""
			}
		case "source-address-book", "source-book":
			n.SourceAddressBook = val
			n.SourceAddress = ""
		case "destination-address", "destination":
			if isAddressLiteral(val) {
				n.DestinationAddress = val
				n.DestinationAddressBook = ""
			} else {
				n.DestinationAddressBook = val
				n.DestinationAddress = ""
			}
		case "destination-address-book", "destination-book":
			n.DestinationAddressBook = val
			n.DestinationAddress = ""
		case "application", "application-set":
			n.Application = val
			n.Protocol = ""
			n.DestinationPort = 0
		case "protocol":
			n.Protocol = val
			n.Application = ""
		case "destination-port", "port":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("destination-port must be an integer")
			}
			n.DestinationPort = v
			n.Application = ""
		case "port-range":
			parts := strings.Split(val, "-")
			if len(parts) != 2 {
				return fmt.Errorf("port-range must be <start>-<end>")
			}
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil {
				return fmt.Errorf("port-range must be <start>-<end>")
			}
			n.PortRangeStart, n.PortRangeEnd = start, end
		case "translate-port":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("translate-port must be an integer")
			}
			n.TranslatePort = v
		case "internal-zone":
			n.InternalZone = val
		case "external-zone":
			n.ExternalZone = val
		case "internal-address":
			n.InternalAddress = val
		case "external-address":
			n.ExternalAddress = val
		default:
			return fmt.Errorf("unknown nat keyword %q", key)
		}
	}
	if n.Kind != "static" && n.Application == "" && n.Protocol == "" {
		n.Protocol = "any"
	}
	if existingIdx >= 0 {
		c.NATRules[existingIdx] = n
		return nil
	}
	c.NATRules = append(c.NATRules, n)
	return nil
}

func (c *Config) setPolicy(args []string) error {
	// policy <from> <to> <name> [match ...] then <permit|deny>
	if len(args) < 4 {
		return fmt.Errorf("usage: set policy <from-zone> <to-zone> <name> match (application <name> | application-set <name> | protocol <tcp|udp|icmp|any> [destination-port <port>]) [source-address <cidr> | source-address-book <name>] [destination-address <cidr> | destination-address-book <name>] then <permit|deny>")
	}
	p := Policy{FromZone: args[0], ToZone: args[1], Name: args[2]}
	i := 3
	if i < len(args) && args[i] == "match" {
		i++
		for i < len(args) && args[i] != "then" {
			key := args[i]
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %q", key)
			}
			val := args[i+1]
			i += 2
			switch key {
			case "protocol":
				p.Protocol = val
				p.Application = ""
			case "destination-port", "port":
				n, err := strconv.Atoi(val)
				if err != nil {
					return fmt.Errorf("destination-port must be an integer")
				}
				p.DestinationPort = n
				p.Application = ""
			case "application", "application-set":
				p.Application = val
				p.Protocol = ""
				p.DestinationPort = 0
			case "source-address", "source":
				if isAddressLiteral(val) {
					p.SourceAddress = val
					p.SourceAddressBook = ""
				} else {
					p.SourceAddressBook = val
					p.SourceAddress = ""
				}
			case "source-address-book", "source-book":
				p.SourceAddressBook = val
				p.SourceAddress = ""
			case "destination-address", "destination":
				if isAddressLiteral(val) {
					p.DestinationAddress = val
					p.DestinationAddressBook = ""
				} else {
					p.DestinationAddressBook = val
					p.DestinationAddress = ""
				}
			case "destination-address-book", "destination-book":
				p.DestinationAddressBook = val
				p.DestinationAddress = ""
			default:
				return fmt.Errorf("unknown match keyword %q", key)
			}
		}
	}
	if p.Application == "" && p.Protocol == "" {
		p.Protocol = "any"
	}
	if i >= len(args) || args[i] != "then" || i+1 != len(args)-1 {
		return fmt.Errorf("expected: then <permit|deny>")
	}
	p.Action = args[i+1]
	key := p.Key()
	for idx := range c.Policies {
		if c.Policies[idx].Key() == key {
			c.Policies[idx] = p
			return nil
		}
	}
	c.Policies = append(c.Policies, p)
	return nil
}

// Delete applies a candidate delete command (without the leading "delete").
func (c *Config) Delete(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete delete command")
	}
	normalized, err := schema.NormalizeCommand(args, true)
	if err != nil {
		return fmt.Errorf("delete: %v", err)
	}
	args = normalized
	target, err := resolveKeyword(args[0],
		"security", "applications", "system", "zone", "interface", "interfaces", "flow",
		"address-book", "application", "application-set", "ipsec", "suricata",
		"threat-feed", "management", "policy", "nat", "vrf", "telemetry", "routing",
		"routing-options", "protocols", "policy-options", "routing-instances", "bridge-domain", "class-of-service")
	if err != nil {
		return fmt.Errorf("delete: %v", err)
	}
	switch target {
	case "security":
		return c.deleteSecurity(args[1:])
	case "applications":
		return c.deleteApplications(args[1:])
	case "interfaces":
		return c.deleteInterfaces(args[1:])
	case "vrf":
		return c.deleteVRF(args[1:])
	case "telemetry":
		return c.deleteTelemetry(args[1:])
	case "routing":
		return c.deleteRouting(args[1:])
	case "routing-options":
		return c.deleteRoutingOptions(args[1:])
	case "protocols":
		return c.deleteProtocols(args[1:])
	case "policy-options":
		return c.deletePolicyOptions(args[1:])
	case "routing-instances":
		return c.deleteRoutingInstances(args[1:])
	case "bridge-domain":
		return c.deleteBridgeDomain(args[1:])
	case "class-of-service":
		return c.deleteClassOfService(args[1:])
	case "system":
		if len(args) >= 2 {
			kw, err := resolveKeyword(args[1], "hostname", "rbac", "auth", "snmp", "services")
			if err == nil && kw == "rbac" {
				return c.deleteSystemRBAC(args[2:])
			}
			if err == nil && kw == "auth" {
				return c.deleteSystemAuth(args[2:])
			}
			if err == nil && kw == "snmp" {
				return c.deleteSystemSNMP(args[2:])
			}
			if err == nil && kw == "services" {
				return c.deleteSystemServices(args[2:])
			}
			if len(args) == 2 && kw == "hostname" {
				c.Hostname = ""
				return nil
			}
		}
		return fmt.Errorf("usage: delete system hostname | rbac ... | auth ... | snmp ... | services ...")
	case "zone":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete zone <zone>")
		}
		out := c.Zones[:0]
		for _, z := range c.Zones {
			if z != args[1] {
				out = append(out, z)
			}
		}
		c.Zones = out
		return nil
	case "interface":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete interface <iface>")
		}
		delete(c.Interfaces, args[1])
		return nil
	case "flow":
		if len(args) == 2 && args[1] == "session-limit" {
			c.Flow.SessionLimit = DefaultSessionLimit
			return nil
		}
		if len(args) == 3 && args[1] == "timeout" {
			switch args[2] {
			case "tcp-established":
				c.Flow.TCPEstablished = DefaultTCPEstablished
			case "tcp-unreplied":
				c.Flow.TCPUnreplied = DefaultTCPUnreplied
			case "udp":
				c.Flow.UDPTimeout = DefaultUDPTimeout
			case "icmp":
				c.Flow.ICMPTimeout = DefaultICMPTimeout
			default:
				return fmt.Errorf("unknown timeout %q", args[2])
			}
			return nil
		}
		if len(args) == 2 && args[1] == "traceoptions" {
			return c.deleteFlowTraceOptions()
		}
		return fmt.Errorf("usage: delete flow session-limit | delete flow timeout <name> | delete flow traceoptions")
	case "address-book":
		if len(args) == 2 {
			delete(c.AddressBooks, args[1])
			return nil
		}
		if len(args) == 4 && args[2] == "address" {
			entries := c.AddressBooks[args[1]]
			target := normalizeCIDR(args[3])
			if validateCIDR(target) != nil {
				target = args[3]
			}
			out := entries[:0]
			for _, e := range entries {
				if normalizeCIDR(e) != target {
					out = append(out, e)
				}
			}
			if len(out) == 0 {
				delete(c.AddressBooks, args[1])
			} else {
				c.AddressBooks[args[1]] = out
			}
			return nil
		}
		return fmt.Errorf("usage: delete address-book <name> [address <ip-or-cidr>]")
	case "application":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete application <name>")
		}
		delete(c.Applications, args[1])
		return nil
	case "application-set":
		if len(args) == 2 {
			delete(c.ApplicationSets, args[1])
			return nil
		}
		if len(args) == 4 && args[2] == "application" {
			set := c.ApplicationSets[args[1]]
			out := set.Members[:0]
			for _, m := range set.Members {
				if m != args[3] {
					out = append(out, m)
				}
			}
			if len(out) == 0 {
				delete(c.ApplicationSets, args[1])
			} else {
				c.ApplicationSets[args[1]] = ApplicationSet{Members: out}
			}
			return nil
		}
		return fmt.Errorf("usage: delete application-set <name> [application <application-name>]")
	case "nat":
		if len(args) >= 3 && (args[1] == "source" || args[1] == "destination" || args[1] == "static") && args[2] == "rule-set" {
			return c.deleteNATRuleSetCommand(args[1], args[2:])
		}
		if len(args) >= 3 && (args[1] == "source" || args[1] == "destination") && args[2] == "pool" {
			return c.deleteNATPool(args[3:])
		}
		if len(args) >= 2 && args[1] == "pool" {
			return c.deleteNATPool(args[2:])
		}
		if len(args) == 2 {
			for i, n := range c.NATRules {
				if n.Name == args[1] {
					c.NATRules = append(c.NATRules[:i], c.NATRules[i+1:]...)
					return nil
				}
			}
			return fmt.Errorf("nat rule %q not found", args[1])
		}
		if len(args) >= 3 {
			name := args[2]
			idx := -1
			for i, n := range c.NATRules {
				if n.Name == name {
					idx = i
					break
				}
			}
			if idx < 0 {
				return fmt.Errorf("nat rule %q not found", name)
			}
			if len(args) == 3 {
				c.NATRules = append(c.NATRules[:idx], c.NATRules[idx+1:]...)
				return nil
			}
			n := &c.NATRules[idx]
			switch args[3] {
			case "from-zone":
				n.FromZone = ""
			case "to-zone":
				n.ToZone = ""
			case "internal-zone":
				n.InternalZone = ""
			case "external-zone":
				n.ExternalZone = ""
			case "internal-address":
				n.InternalAddress = ""
			case "external-address":
				n.ExternalAddress = ""
			case "source-address":
				n.SourceAddress = ""
			case "source-address-book":
				n.SourceAddressBook = ""
			case "destination-address":
				n.DestinationAddress = ""
			case "destination-address-book":
				n.DestinationAddressBook = ""
			case "application", "application-set":
				n.Application = ""
			case "protocol":
				n.Protocol = ""
			case "destination-port":
				n.DestinationPort = 0
			case "port-range":
				n.PortRangeStart, n.PortRangeEnd = 0, 0
			case "translate-port":
				n.TranslatePort = 0
			case "translate":
				n.TranslateSource, n.TranslateSourcePool, n.TranslateDestination = "", "", ""
			default:
				return fmt.Errorf("unknown nat delete keyword %q", args[3])
			}
			return nil
		}
		return fmt.Errorf("usage: delete nat <name>")
	case "management":
		if len(args) == 1 {
			c.Management = nil
			return nil
		}
		if len(args) != 3 || args[1] != "allowed-source" {
			return fmt.Errorf("usage: delete management [allowed-source <ip-or-cidr>]")
		}
		if c.Management == nil {
			return nil
		}
		target := normalizeCIDR(args[2])
		if validateCIDR(target) != nil {
			target = args[2]
		}
		out := c.Management.AllowedSources[:0]
		for _, e := range c.Management.AllowedSources {
			if normalizeCIDR(e) != target {
				out = append(out, e)
			}
		}
		if len(out) == 0 {
			c.Management = nil
		} else {
			c.Management.AllowedSources = out
		}
		return nil
	case "threat-feed":
		return c.deleteThreatFeed(args[1:])
	case "suricata":
		if len(args) == 1 {
			c.Suricata = DefaultSuricata()
			return nil
		}
		if len(args) != 2 {
			return fmt.Errorf("usage: delete suricata [enabled|eve-log|block-alerts|block-timeout|mode|failure-policy|inspection-timeout|verdict-socket|verdict-command]")
		}
		d := DefaultSuricata()
		switch args[1] {
		case "enabled":
			c.Suricata.Enabled = d.Enabled
		case "eve-log":
			c.Suricata.EveLog = d.EveLog
		case "block-alerts":
			c.Suricata.BlockAlerts = d.BlockAlerts
		case "block-timeout":
			c.Suricata.BlockTimeout = d.BlockTimeout
		case "mode":
			c.Suricata.Mode = d.Mode
		case "failure-policy":
			c.Suricata.FailurePolicy = d.FailurePolicy
		case "inspection-timeout":
			c.Suricata.InspectionTimeout = d.InspectionTimeout
		case "verdict-socket":
			c.Suricata.VerdictSocket = d.VerdictSocket
		case "verdict-command":
			c.Suricata.VerdictCommand = d.VerdictCommand
		default:
			return fmt.Errorf("unknown suricata keyword %q", args[1])
		}
		return nil
	case "ipsec":
		if len(args) == 2 && args[1] == "local-key" {
			c.IPsecLocalKey = ""
			return nil
		}
		if len(args) < 3 || args[1] != "profile" {
			return fmt.Errorf("usage: delete ipsec profile <name> | delete ipsec local-key")
		}
		idx := -1
		for i, p := range c.IPsecProfiles {
			if p.Name == args[2] {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("ipsec profile %q not found", args[2])
		}
		if len(args) == 3 {
			c.IPsecProfiles = append(c.IPsecProfiles[:idx], c.IPsecProfiles[idx+1:]...)
			return nil
		}
		p := &c.IPsecProfiles[idx]
		switch args[3] {
		case "zone":
			p.Zone = ""
		case "interface":
			p.Interface = ""
		case "local-address":
			p.LocalAddress = ""
		case "remote-address":
			p.RemoteAddress = ""
		case "local-subnet", "remote-subnet", "local-traffic-selector", "remote-traffic-selector":
			p.TrafficSelectors = nil
			p.LocalTrafficSelector, p.RemoteTrafficSelector = "", ""
		case "pre-shared-key", "psk":
			p.PreSharedKey = ""
		case "auth-method":
			p.AuthMethod = ""
		case "certificate":
			p.CertificateFile = ""
		case "local-id":
			p.LocalID = ""
		case "remote-id":
			p.RemoteID = ""
		case "protocol":
			p.Protocol = ""
		case "port-range":
			p.PortRangeStart, p.PortRangeEnd = 0, 0
		case "initiator":
			p.Initiator = false
		case "udp-encap":
			p.UDPEncapsulation = false
		case "nat-traversal":
			p.DisableNATTraversal = false
		default:
			return fmt.Errorf("unknown ipsec profile delete keyword %q", args[3])
		}
		return nil
	case "policy":
		if len(args) != 4 {
			return fmt.Errorf("usage: delete policy <from-zone> <to-zone> <name>")
		}
		key := args[1] + "/" + args[2] + "/" + args[3]
		for i, p := range c.Policies {
			if p.Key() == key {
				c.Policies = append(c.Policies[:i], c.Policies[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("policy %q not found", key)
	default:
		return fmt.Errorf("unknown delete target %q", args[0])
	}
}

func isAddressLiteral(s string) bool {
	return validateCIDR(s) == nil
}

// Render returns the human-readable configuration text.
func (c Config) Render() string {
	var b strings.Builder
	b.WriteString("system {\n")
	if c.Hostname != "" {
		fmt.Fprintf(&b, "    hostname %s;\n", c.Hostname)
	}
	if c.RBAC != nil {
		fmt.Fprintf(&b, "    rbac {\n        enabled %v;\n        default-role %s;\n", c.RBAC.Enabled, c.RBAC.DefaultRole)
		users := make([]string, 0, len(c.RBAC.Users))
		for u := range c.RBAC.Users {
			users = append(users, u)
		}
		sort.Strings(users)
		for _, u := range users {
			fmt.Fprintf(&b, "        user %s role %s;\n", u, c.RBAC.Users[u])
		}
		b.WriteString("    }\n")
	}
	c.renderAuthHuman(&b)
	c.renderSNMPHuman(&b)
	c.renderServicesHuman(&b)
	b.WriteString("}\n")
	c.renderQoSHuman(&b)
	c.renderBridgeDomainsHuman(&b)
	if c.Management != nil && len(c.Management.AllowedSources) > 0 {
		b.WriteString("management {\n")
		for _, src := range c.Management.AllowedSources {
			fmt.Fprintf(&b, "    allowed-source %s;\n", src)
		}
		b.WriteString("}\n")
	}
	if c.Telemetry != nil {
		b.WriteString("telemetry {\n")
		if p := c.Telemetry.IPFIX; p != nil {
			fmt.Fprintf(&b, "    ipfix {\n        collector %s;\n        port %d;\n        protocol %s;\n        source-id %d;\n        interval %d;\n    }\n",
				p.Collector, p.Port, p.Protocol, p.SourceID, p.Interval)
		}
		if s := c.Telemetry.Syslog; s != nil {
			fmt.Fprintf(&b, "    syslog {\n        host %s;\n        port %d;\n        protocol %s;\n        facility %s;\n    }\n",
				s.Host, s.Port, s.Protocol, s.Facility)
		}
		b.WriteString("}\n")
	}
	if c.Routing != nil {
		r := c.Routing
		b.WriteString("routing {\n    frr {\n")
		fmt.Fprintf(&b, "        enabled %v;\n        config-file %s;\n        reload-command %s;\n        sync-routes %v;\n    }\n", r.FRR.Enabled, r.FRR.ConfigFile, r.FRR.ReloadCommand, !r.FRR.DisableRouteSync)
		if r.BGP != nil {
			b.WriteString("    bgp {\n")
			if r.BGP.LocalAS != 0 {
				fmt.Fprintf(&b, "        local-as %d;\n", r.BGP.LocalAS)
			}
			if r.BGP.RouterID != "" {
				fmt.Fprintf(&b, "        router-id %s;\n", r.BGP.RouterID)
			}
			for _, n := range r.BGP.Neighbors {
				fmt.Fprintf(&b, "        neighbor %s {\n            remote-as %d;\n", n.Address, n.RemoteAS)
				if n.Description != "" {
					fmt.Fprintf(&b, "            description %s;\n", n.Description)
				}
				if n.Password != "" {
					b.WriteString("            password ********;\n")
				}
				if n.UpdateSource != "" {
					fmt.Fprintf(&b, "            update-source %s;\n", n.UpdateSource)
				}
				if n.BFD {
					b.WriteString("            bfd;\n")
				}
				if n.RouteMapIn != "" {
					fmt.Fprintf(&b, "            route-map-in %s;\n", n.RouteMapIn)
				}
				if n.RouteMapOut != "" {
					fmt.Fprintf(&b, "            route-map-out %s;\n", n.RouteMapOut)
				}
				b.WriteString("        }\n")
			}
			for _, n := range r.BGP.Networks {
				fmt.Fprintf(&b, "        network %s", n.Prefix)
				if n.RouteMap != "" {
					fmt.Fprintf(&b, " route-map %s", n.RouteMap)
				}
				b.WriteString(";\n")
			}
			b.WriteString("    }\n")
		}
		if r.OSPF != nil {
			b.WriteString("    ospf {\n")
			if r.OSPF.RouterID != "" {
				fmt.Fprintf(&b, "        router-id %s;\n", r.OSPF.RouterID)
			}
			for _, oi := range r.OSPF.Interfaces {
				fmt.Fprintf(&b, "        interface %s {\n            area %s;\n", oi.Name, oi.Area)
				if oi.Passive {
					b.WriteString("            passive;\n")
				}
				if oi.BFD {
					b.WriteString("            bfd;\n")
				}
				if oi.Cost != 0 {
					fmt.Fprintf(&b, "            cost %d;\n", oi.Cost)
				}
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n")
		}
		if r.BFD != nil {
			fmt.Fprintf(&b, "    bfd {\n        enabled %v;\n        min-rx %d;\n        min-tx %d;\n        multiplier %d;\n    }\n", r.BFD.Enabled, r.BFD.MinRX, r.BFD.MinTX, r.BFD.Multiplier)
		}
		b.WriteString("}\n")
	}
	c.renderRoutingSyntaxHuman(&b)
	b.WriteString("security {\n    address-book {\n")
	if len(c.NamedAddresses) > 0 || len(c.AddressSets) > 0 {
		b.WriteString("        global {\n")
		namedNames := make([]string, 0, len(c.NamedAddresses))
		for name := range c.NamedAddresses {
			namedNames = append(namedNames, name)
		}
		sort.Strings(namedNames)
		for _, name := range namedNames {
			addr := c.NamedAddresses[name]
			fmt.Fprintf(&b, "            address %s {\n", name)
			entries := append([]string(nil), addr.Addresses...)
			sort.Strings(entries)
			for _, entry := range entries {
				fmt.Fprintf(&b, "                address %s;\n", entry)
			}
			dnsNames := append([]string(nil), addr.DNSNames...)
			sort.Strings(dnsNames)
			for _, dns := range dnsNames {
				fmt.Fprintf(&b, "                dns-name %s;\n", dns)
			}
			b.WriteString("            }\n")
		}
		setNames := make([]string, 0, len(c.AddressSets))
		for name := range c.AddressSets {
			setNames = append(setNames, name)
		}
		sort.Strings(setNames)
		for _, name := range setNames {
			fmt.Fprintf(&b, "            address-set %s {\n", name)
			members := append([]string(nil), c.AddressSets[name].Members...)
			sort.Strings(members)
			for _, member := range members {
				fmt.Fprintf(&b, "                address %s;\n", member)
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	bookNames := make([]string, 0, len(c.AddressBooks))
	for name := range c.AddressBooks {
		bookNames = append(bookNames, name)
	}
	sort.Strings(bookNames)
	for _, name := range bookNames {
		fmt.Fprintf(&b, "        %s {\n", name)
		entries := append([]string(nil), c.AddressBooks[name]...)
		sort.Strings(entries)
		for _, entry := range entries {
			fmt.Fprintf(&b, "            address %s;\n", entry)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n    applications {\n")
	appNames := make([]string, 0, len(c.Applications))
	for name := range c.Applications {
		appNames = append(appNames, name)
	}
	sort.Strings(appNames)
	for _, name := range appNames {
		app := c.Applications[name]
		fmt.Fprintf(&b, "        %s {\n            protocol %s;\n", name, app.Protocol)
		if app.DestinationPort != 0 {
			fmt.Fprintf(&b, "            destination-port %d;\n", app.DestinationPort)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n    application-sets {\n")
	setNames := make([]string, 0, len(c.ApplicationSets))
	for name := range c.ApplicationSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	for _, name := range setNames {
		fmt.Fprintf(&b, "        %s {\n", name)
		members := append([]string(nil), c.ApplicationSets[name].Members...)
		sort.Strings(members)
		for _, member := range members {
			fmt.Fprintf(&b, "            application %s;\n", member)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n    zones {\n")
	zones := append([]string(nil), c.Zones...)
	sort.Strings(zones)
	for _, z := range zones {
		fmt.Fprintf(&b, "        %s;\n", z)
	}
	b.WriteString("    }\n    interfaces {\n")
	ifaceSet := map[string]bool{}
	for i := range c.Interfaces {
		ifaceSet[i] = true
	}
	for i := range c.InterfaceConfigs {
		ifaceSet[i] = true
	}
	ifaces := make([]string, 0, len(ifaceSet))
	for i := range ifaceSet {
		ifaces = append(ifaces, i)
	}
	sort.Strings(ifaces)
	for _, iface := range ifaces {
		fmt.Fprintf(&b, "        %s {\n", iface)
		if zone := c.Interfaces[iface]; zone != "" {
			fmt.Fprintf(&b, "            zone %s;\n", zone)
		}
		if vrf := c.InterfaceVRFs[iface]; vrf != "" {
			fmt.Fprintf(&b, "            vrf %s;\n", vrf)
		}
		c.renderInterfaceDetailsHuman(&b, iface, "            ")
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
	if len(c.VRFs) > 0 {
		b.WriteString("    vrfs {\n")
		for _, name := range sortedKeys(c.VRFs) {
			fmt.Fprintf(&b, "        %s {\n            table %d;\n        }\n", name, c.VRFs[name].Table)
		}
		b.WriteString("    }\n")
	}
	if len(c.VLANs) > 0 {
		b.WriteString("    vlans {\n")
		for _, name := range sortedKeys(c.VLANs) {
			v := c.VLANs[name]
			fmt.Fprintf(&b, "        %s {\n            parent %s;\n            vlan %d;\n        }\n", name, v.Parent, v.ID)
		}
		b.WriteString("    }\n")
	}
	if len(c.ZoneProtections) > 0 {
		b.WriteString("    zone-protection {\n")
		for _, zone := range sortedKeys(c.ZoneProtections) {
			p := c.ZoneProtections[zone]
			fmt.Fprintf(&b, "        %s {\n", zone)
			if p.MaxSessions > 0 {
				fmt.Fprintf(&b, "            max-sessions %d;\n", p.MaxSessions)
			}
			if p.SessionRate > 0 {
				fmt.Fprintf(&b, "            session-rate %d;\n", p.SessionRate)
			}
			if p.SessionBurst > 0 {
				fmt.Fprintf(&b, "            session-burst %d;\n", p.SessionBurst)
			}
			if p.PacketRate > 0 {
				fmt.Fprintf(&b, "            packet-rate %d;\n", p.PacketRate)
			}
			if p.PacketBurst > 0 {
				fmt.Fprintf(&b, "            packet-burst %d;\n", p.PacketBurst)
			}
			if p.AntiSpoof {
				b.WriteString("            anti-spoof;\n")
			}
			for _, src := range p.AllowedSources {
				fmt.Fprintf(&b, "            allowed-source %s;\n", src)
			}
			b.WriteString("        }\n")
		}
		b.WriteString("    }\n")
	}
	c.renderScreensHuman(&b, "    ")
	if len(c.Bonds) > 0 {
		b.WriteString("    bonds {\n")
		for _, name := range sortedKeys(c.Bonds) {
			bond := c.Bonds[name]
			mode := bond.Mode
			if mode == "" {
				mode = "active"
			}
			fmt.Fprintf(&b, "        %s {\n            lacp %s;\n", name, mode)
			for _, m := range bond.Members {
				fmt.Fprintf(&b, "            member %s;\n", m)
			}
			b.WriteString("        }\n")
		}
		b.WriteString("    }\n")
	}
	b.WriteString("    nat {\n")
	for _, name := range sortedKeys(c.NATPools) {
		pool := c.NATPools[name]
		fmt.Fprintf(&b, "        pool %s {\n", name)
		for _, addr := range pool.Addresses {
			fmt.Fprintf(&b, "            address %s;\n", addr)
		}
		if pool.PortRangeStart != 0 {
			fmt.Fprintf(&b, "            port-range %d-%d;\n", pool.PortRangeStart, pool.PortRangeEnd)
		}
		b.WriteString("        }\n")
	}
	c.renderNATRuleSetsHuman(&b, "        ")
	for _, n := range c.NATRules {
		if n.RuleSet != "" {
			continue
		}
		fmt.Fprintf(&b, "        rule %s {\n            type %s;\n", n.Name, n.Kind)
		if n.Kind == "static" {
			fmt.Fprintf(&b, "            internal-zone %s;\n            external-zone %s;\n            internal-address %s;\n            external-address %s;\n", n.InternalZone, n.ExternalZone, n.InternalAddress, n.ExternalAddress)
		} else {
			fmt.Fprintf(&b, "            from-zone %s;\n            to-zone %s;\n", n.FromZone, n.ToZone)
			fmt.Fprintf(&b, "            match {\n")
			if n.Application != "" {
				if _, isSet := c.ApplicationSets[n.Application]; isSet {
					fmt.Fprintf(&b, "                application-set %s;\n", n.Application)
				} else {
					fmt.Fprintf(&b, "                application %s;\n", n.Application)
				}
			} else {
				fmt.Fprintf(&b, "                protocol %s;\n", n.Protocol)
				if n.DestinationPort != 0 {
					fmt.Fprintf(&b, "                destination-port %d;\n", n.DestinationPort)
				}
			}
			if n.SourceAddress != "" {
				fmt.Fprintf(&b, "                source-address %s;\n", n.SourceAddress)
			}
			if n.SourceAddressBook != "" {
				fmt.Fprintf(&b, "                source-address-book %s;\n", n.SourceAddressBook)
			}
			if n.DestinationAddress != "" {
				fmt.Fprintf(&b, "                destination-address %s;\n", n.DestinationAddress)
			}
			if n.DestinationAddressBook != "" {
				fmt.Fprintf(&b, "                destination-address-book %s;\n", n.DestinationAddressBook)
			}
			b.WriteString("            }\n")
			switch n.Kind {
			case "snat":
				if n.TranslateSourcePool != "" {
					fmt.Fprintf(&b, "            translate source-pool %s;\n", n.TranslateSourcePool)
				} else {
					fmt.Fprintf(&b, "            translate source %s;\n", n.TranslateSource)
				}
				if n.PortRangeStart != 0 {
					fmt.Fprintf(&b, "            port-range %d-%d;\n", n.PortRangeStart, n.PortRangeEnd)
				}
			case "dnat":
				fmt.Fprintf(&b, "            translate destination %s;\n", n.TranslateDestination)
				if n.TranslatePort != 0 {
					fmt.Fprintf(&b, "            translate-port %d;\n", n.TranslatePort)
				}
			case "twice", "hairpin":
				fmt.Fprintf(&b, "            translate source %s;\n", n.TranslateSource)
				if n.PortRangeStart != 0 {
					fmt.Fprintf(&b, "            port-range %d-%d;\n", n.PortRangeStart, n.PortRangeEnd)
				}
				fmt.Fprintf(&b, "            translate destination %s;\n", n.TranslateDestination)
				if n.TranslatePort != 0 {
					fmt.Fprintf(&b, "            translate-port %d;\n", n.TranslatePort)
				}
			}
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
	c.renderIKEHuman(&b)
	c.renderWireGuardHuman(&b)
	c.renderTransitionHuman(&b)
	b.WriteString("    ipsec {\n")
	if c.IPsecLocalKey != "" {
		fmt.Fprintf(&b, "        local-key %s;\n", c.IPsecLocalKey)
	}
	for _, p := range c.IPsecProfiles {
		fmt.Fprintf(&b, "        profile %s {\n            type ikev2;\n            zone %s;\n            interface %s;\n", p.Name, p.Zone, p.Interface)
		fmt.Fprintf(&b, "            local-address %s;\n            remote-address %s;\n", p.LocalAddress, p.RemoteAddress)
		if p.LocalID != "" {
			fmt.Fprintf(&b, "            local-id %s;\n", p.LocalID)
		}
		if p.RemoteID != "" {
			fmt.Fprintf(&b, "            remote-id %s;\n", p.RemoteID)
		}
		for _, sel := range p.Selectors() {
			fmt.Fprintf(&b, "            local-subnet %s;\n            remote-subnet %s;\n", sel.Local, sel.Remote)
		}
		if p.EffectiveAuthMethod() == "rsa-sig" {
			fmt.Fprintf(&b, "            auth-method rsa-sig;\n            certificate %s;\n", p.CertificateFile)
		} else {
			fmt.Fprintf(&b, "            pre-shared-key ********;\n")
		}
		if p.DisableNATTraversal {
			b.WriteString("            nat-traversal false;\n")
		}
		if p.UDPEncapsulation {
			b.WriteString("            udp-encap;\n")
		}
		if p.Protocol != "" && p.Protocol != "any" {
			fmt.Fprintf(&b, "            protocol %s;\n", p.Protocol)
		}
		if p.PortRangeStart != 0 || (p.PortRangeEnd != 0 && p.PortRangeEnd != 65535) {
			fmt.Fprintf(&b, "            port-range %d-%d;\n", p.PortRangeStart, p.PortRangeEnd)
		}
		if p.Initiator {
			b.WriteString("            initiator;\n")
		}
		b.WriteString("        }\n")
	}
	c.renderIPsecHierarchyHuman(&b)
	b.WriteString("    }\n")
	c.renderPolicyTestsHuman(&b)
	b.WriteString("    suricata {\n")
	fmt.Fprintf(&b, "        enabled %v;\n        eve-log %s;\n        block-alerts %v;\n        block-timeout %d;\n        mode %s;\n        failure-policy %s;\n        inspection-timeout %d;\n        verdict-socket %s;\n", c.Suricata.Enabled, c.Suricata.EveLog, c.Suricata.BlockAlerts, c.Suricata.BlockTimeout, c.Suricata.Mode, c.Suricata.FailurePolicy, c.Suricata.InspectionTimeout, c.Suricata.VerdictSocket)
	if c.Suricata.VerdictCommand != "" {
		fmt.Fprintf(&b, "        verdict-command %s;\n", c.Suricata.VerdictCommand)
	}
	b.WriteString("    }\n")
	if len(c.ThreatFeeds) > 0 {
		b.WriteString("    threat-feeds {\n")
		names := make([]string, 0, len(c.ThreatFeeds))
		for name := range c.ThreatFeeds {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			feed := c.ThreatFeeds[name]
			fmt.Fprintf(&b, "        feed %s {\n            url %s;\n            interval %d;\n        }\n", name, feed.URL, feed.Interval)
		}
		b.WriteString("    }\n")
	}
	if len(c.Schedules) > 0 {
		b.WriteString("    schedules {\n")
		scheduleNames := make([]string, 0, len(c.Schedules))
		for name := range c.Schedules {
			scheduleNames = append(scheduleNames, name)
		}
		sort.Strings(scheduleNames)
		for _, name := range scheduleNames {
			sch := c.Schedules[name]
			fmt.Fprintf(&b, "        %s {\n            daily start-time %s end-time %s;\n", name, sch.StartTime, sch.EndTime)
			if len(sch.Days) > 0 {
				fmt.Fprintf(&b, "            days %s;\n", strings.Join(sch.Days, " "))
			}
			b.WriteString("        }\n")
		}
		b.WriteString("    }\n")
	}
	b.WriteString("    policies {\n")
	type pair struct{ from, to string }
	pairs := []pair{}
	seen := map[pair]bool{}
	for _, p := range c.Policies {
		k := pair{p.FromZone, p.ToZone}
		if !seen[k] {
			seen[k] = true
			pairs = append(pairs, k)
		}
	}
	for _, k := range pairs {
		fmt.Fprintf(&b, "        from-zone %s to-zone %s {\n", k.from, k.to)
		for _, p := range c.Policies {
			if p.FromZone != k.from || p.ToZone != k.to {
				continue
			}
			fmt.Fprintf(&b, "            policy %s {\n                match {\n", p.Name)
			if p.Application != "" {
				if _, isSet := c.ApplicationSets[p.Application]; isSet {
					fmt.Fprintf(&b, "                    application-set %s;\n", p.Application)
				} else {
					fmt.Fprintf(&b, "                    application %s;\n", p.Application)
				}
			} else {
				fmt.Fprintf(&b, "                    protocol %s;\n", p.Protocol)
				if p.DestinationPort != 0 {
					fmt.Fprintf(&b, "                    destination-port %d;\n", p.DestinationPort)
				}
			}
			if p.SourceAddress != "" {
				fmt.Fprintf(&b, "                    source-address %s;\n", p.SourceAddress)
			}
			if p.SourceAddressBook != "" {
				fmt.Fprintf(&b, "                    source-address-book %s;\n", p.SourceAddressBook)
			}
			if len(p.SourceAddressRefs) > 0 {
				fmt.Fprintf(&b, "                    source-address [ %s ];\n", strings.Join(p.SourceAddressRefs, " "))
			}
			if p.DestinationAddress != "" {
				fmt.Fprintf(&b, "                    destination-address %s;\n", p.DestinationAddress)
			}
			if p.DestinationAddressBook != "" {
				fmt.Fprintf(&b, "                    destination-address-book %s;\n", p.DestinationAddressBook)
			}
			if len(p.DestinationAddressRefs) > 0 {
				fmt.Fprintf(&b, "                    destination-address [ %s ];\n", strings.Join(p.DestinationAddressRefs, " "))
			}
			b.WriteString("                }\n")
			if p.Description != "" {
				fmt.Fprintf(&b, "                description \"%s\";\n", p.Description)
			}
			if p.SchedulerName != "" {
				fmt.Fprintf(&b, "                scheduler-name %s;\n", p.SchedulerName)
			}
			if p.Inactive {
				b.WriteString("                inactive;\n")
			}
			fmt.Fprintf(&b, "                then %s;\n", p.Action)
			if p.Inspect {
				b.WriteString("                then inspect;\n")
			}
			if p.LogSessionInit {
				b.WriteString("                then log session-init;\n")
			}
			if p.LogSessionClose {
				b.WriteString("                then log session-close;\n")
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n    flow {\n")
	fmt.Fprintf(&b, "        session-limit %d;\n", c.Flow.SessionLimit)
	if t := c.Flow.TraceOptions; t != nil {
		fmt.Fprintf(&b, "        traceoptions {\n            file %s;\n", t.File)
		if t.Match != "" {
			fmt.Fprintf(&b, "            match %s;\n", t.Match)
		}
		fmt.Fprintf(&b, "            records %d;\n            duration %d;\n            max-size %d;\n        }\n", t.Records, t.Duration, t.MaxBytes)
	}
	b.WriteString("        timeout {\n")
	fmt.Fprintf(&b, "            tcp-established %d;\n", c.Flow.TCPEstablished)
	fmt.Fprintf(&b, "            tcp-unreplied %d;\n", c.Flow.TCPUnreplied)
	fmt.Fprintf(&b, "            udp %d;\n", c.Flow.UDPTimeout)
	fmt.Fprintf(&b, "            icmp %d;\n", c.Flow.ICMPTimeout)
	b.WriteString("        }\n    }\n")
	c.renderPKIHuman(&b)
	b.WriteString("}\n")
	return b.String()
}

// Diff returns a line-oriented diff from committed to candidate. An empty
// string means the configurations are identical.
func Diff(committed, candidate Config) string {
	a := strings.Split(strings.TrimRight(committed.Render(), "\n"), "\n")
	b := strings.Split(strings.TrimRight(candidate.Render(), "\n"), "\n")
	if committed.Render() == candidate.Render() {
		a, _ := committed.Marshal()
		b, _ := candidate.Marshal()
		if string(a) == string(b) {
			return ""
		}
		return "--- committed\n+++ candidate\n~ ipsec profile pre-shared-key or metadata changed\n"
	}
	// LCS-based diff.
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- committed\n+++ candidate\n")
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			fmt.Fprintf(&out, " %s\n", a[i])
			i++
			j++
		case j < len(b) && (i == len(a) || dp[i][j+1] >= dp[i+1][j]):
			fmt.Fprintf(&out, "+%s\n", b[j])
			j++
		default:
			fmt.Fprintf(&out, "-%s\n", a[i])
			i++
		}
	}
	return out.String()
}

func normalizeUniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
