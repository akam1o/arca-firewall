package netconf

import (
	"encoding/xml"
	"sort"

	"github.com/akam1o/arca-firewall/internal/config"
)

const ConfigNamespace = "urn:arca-firewall:config:1.0"

type XMLConfig struct {
	XMLName             xml.Name               `xml:"config"`
	Hostname            string                 `xml:"hostname,omitempty"`
	Zones               XMLZones               `xml:"zones"`
	Interfaces          XMLInterfaces          `xml:"interfaces"`
	AddressBooks        XMLAddressBooks        `xml:"address-books"`
	NamedAddresses      XMLNamedAddresses      `xml:"named-addresses"`
	AddressSets         XMLAddressSets         `xml:"address-sets"`
	Schedules           XMLSchedules           `xml:"schedules"`
	VLANs               XMLVLANs               `xml:"vlans"`
	InterfaceConfigs    XMLInterfaceConfigs    `xml:"interface-configs"`
	BridgeDomains       XMLBridgeDomains       `xml:"bridge-domains"`
	Bonds               XMLBonds               `xml:"bonds"`
	VRFs                XMLVRFs                `xml:"vrfs"`
	InterfaceVRFs       XMLInterfaceVRFs       `xml:"interface-vrfs"`
	ZoneProtections     XMLZoneProtections     `xml:"zone-protections"`
	Telemetry           *XMLTelemetry          `xml:"telemetry,omitempty"`
	RBAC                *XMLRBAC               `xml:"rbac,omitempty"`
	Auth                *XMLAuth               `xml:"auth,omitempty"`
	SNMP                *XMLSNMP               `xml:"snmp,omitempty"`
	Applications        XMLApplications        `xml:"applications"`
	AppSets             XMLApplicationSets     `xml:"application-sets"`
	NATRules            XMLNATRules            `xml:"nat-rules"`
	NATRuleSets         XMLNATRuleSets         `xml:"nat-rule-sets"`
	NATPools            XMLNATPools            `xml:"nat-pools"`
	ScreenProfiles      XMLScreenProfiles      `xml:"screen-profiles"`
	ZoneScreens         XMLZoneScreens         `xml:"zone-screens"`
	ZoneHostInbound     XMLZoneHostInbounds    `xml:"zone-host-inbound"`
	IPsecProfiles       XMLIPsecProfiles       `xml:"ipsec-profiles"`
	IPsecLocalKey       string                 `xml:"ipsec-local-key,attr,omitempty"`
	IKEProposals        XMLIKEProposals        `xml:"ike-proposals"`
	IKEPolicies         XMLIKEPolicies         `xml:"ike-policies"`
	IKEGateways         XMLIKEGateways         `xml:"ike-gateways"`
	IPsecProposals      XMLIPsecProposals      `xml:"ipsec-proposals"`
	IPsecPolicies       XMLIPsecPolicies       `xml:"ipsec-policies"`
	IPsecVPNs           XMLIPsecVPNs           `xml:"ipsec-vpns"`
	IKERemoteAccesses   XMLIKERemoteAccesses   `xml:"ike-remote-accesses"`
	WireGuardInterfaces XMLWireGuardInterfaces `xml:"wireguard-interfaces"`
	NAT64               *XMLNAT64              `xml:"nat64,omitempty"`
	NPTv6Bindings       XMLNPTv6Bindings       `xml:"nptv6-bindings"`
	CGNATRules          XMLCGNATRules          `xml:"cgnat-rules"`
	Policies            XMLPolicies            `xml:"policies"`
	Suricata            XMLSuricata            `xml:"suricata"`
	ThreatFeeds         XMLThreatFeeds         `xml:"threat-feeds"`
	PolicyTests         XMLPolicyTests         `xml:"policy-tests"`
	Services            *XMLServices           `xml:"services,omitempty"`
	QoS                 *XMLQoS                `xml:"class-of-service,omitempty"`
	PKI                 *XMLPKI                `xml:"pki,omitempty"`
	Routing             *XMLRouting            `xml:"routing,omitempty"`
	Management          *XMLManagement         `xml:"management,omitempty"`
	Flow                XMLFlow                `xml:"flow"`
	LogicalSystems      *XMLLogicalSystems     `xml:"logical-systems,omitempty"`
	SecurityProfiles    *XMLSecurityProfiles   `xml:"security-profiles,omitempty"`
	Login               *XMLLogin              `xml:"login,omitempty"`
}

// XMLLogicalSystems names the logical systems. Their objects are in the
// lists of the configuration under "<logical system>.<name>".
type XMLLogicalSystems struct {
	Systems []XMLLogicalSystem `xml:"logical-system"`
}
type XMLLogicalSystem struct {
	Name string `xml:"name,attr"`
}
type XMLSecurityProfiles struct {
	Profiles []XMLSecurityProfile `xml:"security-profile"`
}
type XMLSecurityProfile struct {
	Name           string             `xml:"name,attr"`
	Root           bool               `xml:"root-logical-system,attr,omitempty"`
	Limits         []XMLResourceLimit `xml:"limit"`
	LogicalSystems []string           `xml:"logical-system"`
}
type XMLResourceLimit struct {
	Resource string `xml:"resource,attr"`
	Maximum  int    `xml:"maximum,attr,omitempty"`
	Reserved int    `xml:"reserved,attr,omitempty"`
}
type XMLLogin struct {
	Classes []XMLLoginClass `xml:"class"`
	Users   []XMLLoginUser  `xml:"user"`
}
type XMLLoginClass struct {
	Name          string `xml:"name,attr"`
	LogicalSystem string `xml:"logical-system,attr,omitempty"`
}
type XMLLoginUser struct {
	Name  string `xml:"name,attr"`
	Class string `xml:"class,attr"`
}

type XMLManagement struct {
	AllowedSources []string `xml:"allowed-source"`
}

type XMLDHCPServer struct {
	Name      string `xml:"name,attr"`
	Interface string `xml:"interface,attr"`
	PoolStart string `xml:"pool-start,attr"`
	PoolEnd   string `xml:"pool-end,attr"`
	Gateway   string `xml:"gateway,attr"`
	DNS       string `xml:"dns,attr,omitempty"`
	Netmask   string `xml:"netmask,attr,omitempty"`
	ServerID  string `xml:"server-id,attr,omitempty"`
	LeaseTime int    `xml:"lease-time,attr,omitempty"`
}
type XMLDHCPRelay struct {
	Name      string `xml:"name,attr"`
	Interface string `xml:"interface,attr"`
	Server    string `xml:"server,attr"`
	Address   string `xml:"address,attr,omitempty"`
	Option82  bool   `xml:"option82,attr,omitempty"`
}
type XMLDHCPClient struct {
	Name      string `xml:"name,attr"`
	Interface string `xml:"interface,attr"`
	Hostname  string `xml:"hostname,attr,omitempty"`
	RenewTime int    `xml:"renew-time,attr,omitempty"`
}
type XMLDHCPv6PDClient struct {
	Name         string `xml:"name,attr"`
	Interface    string `xml:"interface,attr"`
	PrefixLength int    `xml:"prefix-length,attr,omitempty"`
	RenewTime    int    `xml:"renew-time,attr,omitempty"`
}
type XMLRouterAdvertisement struct {
	Interface         string `xml:"interface,attr"`
	PDClient          string `xml:"pd-client,attr,omitempty"`
	PrefixLength      int    `xml:"prefix-length,attr,omitempty"`
	Lifetime          int    `xml:"lifetime,attr,omitempty"`
	ValidLifetime     int    `xml:"valid-lifetime,attr,omitempty"`
	PreferredLifetime int    `xml:"preferred-lifetime,attr,omitempty"`
	Managed           bool   `xml:"managed,attr,omitempty"`
	OtherConfig       bool   `xml:"other-config,attr,omitempty"`
}
type XMLServices struct {
	DHCPServers          []XMLDHCPServer          `xml:"dhcp-server,omitempty"`
	DHCPRelays           []XMLDHCPRelay           `xml:"dhcp-relay,omitempty"`
	DHCPClients          []XMLDHCPClient          `xml:"dhcp-client,omitempty"`
	DHCPv6PDClients      []XMLDHCPv6PDClient      `xml:"dhcpv6-pd-client,omitempty"`
	RouterAdvertisements []XMLRouterAdvertisement `xml:"router-advertisement,omitempty"`
}

type XMLQoSForwardingClass struct {
	Name        string `xml:"name,attr"`
	Queue       int    `xml:"queue,attr,omitempty"`
	Priority    int    `xml:"priority,attr,omitempty"`
	DSCP        *int   `xml:"dscp,attr,omitempty"`
	Rate        int    `xml:"rate,attr,omitempty"`
	Burst       int    `xml:"burst,attr,omitempty"`
	PoliceRate  int    `xml:"police-rate,attr,omitempty"`
	PoliceBurst int    `xml:"police-burst,attr,omitempty"`
	QueueLimit  int    `xml:"queue-limit,attr,omitempty"`
}
type XMLQoSClassifier struct {
	Name               string `xml:"name,attr"`
	Protocol           string `xml:"protocol,attr,omitempty"`
	DestinationPort    int    `xml:"destination-port,attr,omitempty"`
	SourceAddress      string `xml:"source-address,attr,omitempty"`
	DestinationAddress string `xml:"destination-address,attr,omitempty"`
	DSCP               *int   `xml:"dscp,attr,omitempty"`
	ForwardingClass    string `xml:"forwarding-class,attr"`
}
type XMLQoS struct {
	LineRate               int                     `xml:"line-rate,attr,omitempty"`
	DefaultForwardingClass string                  `xml:"default-forwarding-class,attr,omitempty"`
	ForwardingClasses      []XMLQoSForwardingClass `xml:"forwarding-class,omitempty"`
	Classifiers            []XMLQoSClassifier      `xml:"classifier,omitempty"`
}

type XMLPKICA struct {
	Name            string `xml:"name,attr"`
	CertificateFile string `xml:"certificate-file,attr"`
	CRLFile         string `xml:"crl-file,attr,omitempty"`
	WarnDays        int    `xml:"warn-days,attr,omitempty"`
}
type XMLPKICertificate struct {
	Name            string   `xml:"name,attr"`
	CertificateFile string   `xml:"certificate-file,attr"`
	PrivateKeyFile  string   `xml:"private-key-file,attr"`
	CA              string   `xml:"ca,attr,omitempty"`
	CRLFile         string   `xml:"crl-file,attr,omitempty"`
	WarnDays        int      `xml:"warn-days,attr,omitempty"`
	Services        []string `xml:"service,omitempty"`
}
type XMLPKI struct {
	CAs          []XMLPKICA          `xml:"ca,omitempty"`
	Certificates []XMLPKICertificate `xml:"local,omitempty"`
}

type XMLSuricata struct {
	Enabled           bool   `xml:"enabled,attr"`
	EveLog            string `xml:"eve-log,attr"`
	BlockAlerts       bool   `xml:"block-alerts,attr"`
	BlockTimeout      int    `xml:"block-timeout,attr"`
	Mode              string `xml:"mode,attr,omitempty"`
	FailurePolicy     string `xml:"failure-policy,attr,omitempty"`
	InspectionTimeout int    `xml:"inspection-timeout,attr,omitempty"`
	VerdictSocket     string `xml:"verdict-socket,attr,omitempty"`
	VerdictCommand    string `xml:"verdict-command,attr,omitempty"`
}

type XMLThreatFeed struct {
	Name     string `xml:"name,attr"`
	URL      string `xml:"url,attr"`
	Interval int    `xml:"interval,attr,omitempty"`
}
type XMLThreatFeeds struct {
	Feed []XMLThreatFeed `xml:"feed"`
}

type XMLPolicyTest struct {
	Name            string `xml:"name,attr"`
	FromZone        string `xml:"from-zone,attr"`
	ToZone          string `xml:"to-zone,attr"`
	Protocol        string `xml:"protocol,attr,omitempty"`
	Source          string `xml:"source,attr"`
	Destination     string `xml:"destination,attr"`
	DestinationPort int    `xml:"destination-port,attr,omitempty"`
	Expect          string `xml:"expect,attr"`
	Description     string `xml:"description,attr,omitempty"`

	DynamicApplication string `xml:"dynamic-application,attr,omitempty"`
}
type XMLPolicyTests struct {
	Test []XMLPolicyTest `xml:"test"`
}

type XMLFRR struct {
	Enabled          bool   `xml:"enabled,attr,omitempty"`
	ConfigFile       string `xml:"config-file,attr,omitempty"`
	ReloadCommand    string `xml:"reload-command,attr,omitempty"`
	DisableRouteSync bool   `xml:"disable-route-sync,attr,omitempty"`
}
type XMLBGPNeighbor struct {
	Address      string `xml:"address,attr"`
	Group        string `xml:"group,attr,omitempty"`
	RemoteAS     uint32 `xml:"remote-as,attr"`
	Description  string `xml:"description,attr,omitempty"`
	Password     string `xml:"password,attr,omitempty"`
	UpdateSource string `xml:"update-source,attr,omitempty"`
	BFD          bool   `xml:"bfd,attr,omitempty"`
	RouteMapIn   string `xml:"route-map-in,attr,omitempty"`
	RouteMapOut  string `xml:"route-map-out,attr,omitempty"`
}
type XMLBGPNetwork struct {
	Prefix   string `xml:"prefix,attr"`
	RouteMap string `xml:"route-map,attr,omitempty"`
}
type XMLBGPGroup struct {
	Name   string `xml:"name,attr"`
	Type   string `xml:"type,attr,omitempty"`
	Import string `xml:"import,attr,omitempty"`
	Export string `xml:"export,attr,omitempty"`
}
type XMLBGP struct {
	LocalAS   uint32           `xml:"local-as,attr,omitempty"`
	RouterID  string           `xml:"router-id,attr,omitempty"`
	Groups    []XMLBGPGroup    `xml:"group,omitempty"`
	Neighbors []XMLBGPNeighbor `xml:"neighbor,omitempty"`
	Networks  []XMLBGPNetwork  `xml:"network,omitempty"`
}
type XMLOSPFInterface struct {
	Name     string `xml:"name,attr"`
	Area     string `xml:"area,attr"`
	Passive  bool   `xml:"passive,attr,omitempty"`
	BFD      bool   `xml:"bfd,attr,omitempty"`
	Cost     int    `xml:"cost,attr,omitempty"`
	Priority int    `xml:"priority,attr,omitempty"`
}
type XMLOSPF struct {
	RouterID   string             `xml:"router-id,attr,omitempty"`
	Interfaces []XMLOSPFInterface `xml:"interface,omitempty"`
}
type XMLBFD struct {
	Enabled    bool `xml:"enabled,attr,omitempty"`
	MinRX      int  `xml:"min-rx,attr,omitempty"`
	MinTX      int  `xml:"min-tx,attr,omitempty"`
	Multiplier int  `xml:"multiplier,attr,omitempty"`
}
type XMLStaticRoute struct {
	Prefix   string   `xml:"prefix,attr"`
	NextHop  string   `xml:"next-hop,attr,omitempty"`
	NextHops []string `xml:"next-hop-entry,omitempty"`
	// NextTable is the routing table that looks the destination up again.
	NextTable string `xml:"next-table,attr,omitempty"`
	Distance  int    `xml:"distance,attr,omitempty"`
	BFD       bool   `xml:"bfd,attr,omitempty"`
}

func xmlStaticRoutes(routes []config.StaticRoute) []XMLStaticRoute {
	var out []XMLStaticRoute
	for _, route := range routes {
		out = append(out, XMLStaticRoute{Prefix: route.Prefix, NextHop: route.NextHop, NextHops: append([]string(nil), route.NextHops...), NextTable: route.NextTable, Distance: route.Distance, BFD: route.BFD})
	}
	return out
}

func configStaticRoutes(routes []XMLStaticRoute) []config.StaticRoute {
	var out []config.StaticRoute
	for _, route := range routes {
		out = append(out, config.StaticRoute{Prefix: route.Prefix, NextHop: route.NextHop, NextHops: append([]string(nil), route.NextHops...), NextTable: route.NextTable, Distance: route.Distance, BFD: route.BFD})
	}
	return out
}

type XMLPrefixList struct {
	Name     string   `xml:"name,attr"`
	Prefixes []string `xml:"prefix,omitempty"`
}
type XMLPolicyMatch struct {
	PrefixLists     []string `xml:"prefix-list,omitempty"`
	Protocol        string   `xml:"protocol,attr,omitempty"`
	Neighbor        string   `xml:"neighbor,attr,omitempty"`
	ValidationState string   `xml:"validation-state,attr,omitempty"`
	ASPath          string   `xml:"as-path,attr,omitempty"`
}
type XMLPolicyActions struct {
	Action          string `xml:"action,attr,omitempty"`
	LocalPreference uint32 `xml:"local-preference,attr,omitempty"`
	Community       string `xml:"community,attr,omitempty"`
}
type XMLPolicyTerm struct {
	Name string           `xml:"name,attr"`
	From XMLPolicyMatch   `xml:"from,omitempty"`
	Then XMLPolicyActions `xml:"then,omitempty"`
}
type XMLPolicyStatement struct {
	Name  string          `xml:"name,attr"`
	Terms []XMLPolicyTerm `xml:"term,omitempty"`
}
type XMLRoutingInstance struct {
	Name               string   `xml:"name,attr"`
	InstanceType       string   `xml:"instance-type,attr,omitempty"`
	RouteDistinguisher string   `xml:"route-distinguisher,attr,omitempty"`
	VRFTarget          string   `xml:"vrf-target,attr,omitempty"`
	VRFTargetImport    []string `xml:"vrf-target-import,omitempty"`
	VRFTargetExport    []string `xml:"vrf-target-export,omitempty"`
	VRFImport          []string `xml:"vrf-import,omitempty"`
	VRFExport          []string `xml:"vrf-export,omitempty"`
	Interfaces         []string `xml:"interface,omitempty"`
	Table              int      `xml:"table,attr,omitempty"`
	// StaticRoutes are the routes of the instance's own routing table.
	StaticRoutes []XMLStaticRoute `xml:"static-route,omitempty"`
}
type XMLWANLink struct {
	Name             string `xml:"name,attr"`
	Interface        string `xml:"interface,attr"`
	Gateway          string `xml:"gateway,attr"`
	Probe            string `xml:"probe,attr,omitempty"`
	Interval         int    `xml:"interval,attr,omitempty"`
	Timeout          int    `xml:"timeout,attr,omitempty"`
	FailureThreshold int    `xml:"failure-threshold,attr,omitempty"`
	SuccessThreshold int    `xml:"success-threshold,attr,omitempty"`
	Priority         int    `xml:"priority,attr,omitempty"`
	Table            int    `xml:"table,attr,omitempty"`
	Disabled         bool   `xml:"disabled,attr,omitempty"`
}
type XMLPolicyBasedRoute struct {
	Name               string `xml:"name,attr"`
	FromZone           string `xml:"from-zone,attr,omitempty"`
	SourceAddress      string `xml:"source-address,attr,omitempty"`
	DestinationAddress string `xml:"destination-address,attr,omitempty"`
	Protocol           string `xml:"protocol,attr,omitempty"`
	DestinationPort    int    `xml:"destination-port,attr,omitempty"`
	WANLink            string `xml:"wan-link,attr"`
	Disabled           bool   `xml:"disabled,attr,omitempty"`
}
type XMLRouting struct {
	FRR               XMLFRR                `xml:"frr"`
	RouterID          string                `xml:"router-id,attr,omitempty"`
	BGP               *XMLBGP               `xml:"bgp,omitempty"`
	OSPF              *XMLOSPF              `xml:"ospf,omitempty"`
	BFD               *XMLBFD               `xml:"bfd,omitempty"`
	StaticRoutes      []XMLStaticRoute      `xml:"static-route,omitempty"`
	PrefixLists       []XMLPrefixList       `xml:"prefix-list,omitempty"`
	PolicyStatements  []XMLPolicyStatement  `xml:"policy-statement,omitempty"`
	RoutingInstances  []XMLRoutingInstance  `xml:"routing-instance,omitempty"`
	WANLinks          []XMLWANLink          `xml:"wan-link,omitempty"`
	PolicyBasedRoutes []XMLPolicyBasedRoute `xml:"policy-based-route,omitempty"`
}

type XMLZones struct {
	Zone []string `xml:"zone"`
}

type XMLInterface struct {
	Name string `xml:"name,attr"`
	Zone string `xml:"zone,attr"`
}
type XMLInterfaces struct {
	Interface []XMLInterface `xml:"interface"`
}

type XMLAddressBook struct {
	Name      string   `xml:"name,attr"`
	Addresses []string `xml:"address"`
}
type XMLAddressBooks struct {
	Book []XMLAddressBook `xml:"address-book"`
}

type XMLNamedAddress struct {
	Name      string   `xml:"name,attr"`
	Addresses []string `xml:"address"`
	DNSNames  []string `xml:"dns-name"`
}
type XMLNamedAddresses struct {
	Address []XMLNamedAddress `xml:"address"`
}

type XMLAddressSet struct {
	Name    string   `xml:"name,attr"`
	Members []string `xml:"member"`
}
type XMLAddressSets struct {
	Set []XMLAddressSet `xml:"address-set"`
}

type XMLSchedule struct {
	Name      string   `xml:"name,attr"`
	StartTime string   `xml:"start-time,attr"`
	EndTime   string   `xml:"end-time,attr"`
	Days      []string `xml:"day"`
}
type XMLSchedules struct {
	Schedule []XMLSchedule `xml:"schedule"`
}

type XMLVLAN struct {
	Name   string `xml:"name,attr"`
	Parent string `xml:"parent,attr"`
	ID     int    `xml:"vlan-id,attr"`
	Unit   int    `xml:"unit,attr,omitempty"`
	Junos  bool   `xml:"junos,attr,omitempty"`
}
type XMLVLANs struct {
	VLAN []XMLVLAN `xml:"vlan"`
}

type XMLTunnel struct {
	Source      string `xml:"source,attr,omitempty"`
	Destination string `xml:"destination,attr,omitempty"`
	Protocol    string `xml:"protocol,attr,omitempty"`
}
type XMLInterfaceUnit struct {
	Number int      `xml:"number,attr"`
	VLANID int      `xml:"vlan-id,attr,omitempty"`
	Zone   string   `xml:"zone,attr,omitempty"`
	VRF    string   `xml:"vrf,attr,omitempty"`
	IPv4   []string `xml:"inet-address,omitempty"`
	IPv6   []string `xml:"inet6-address,omitempty"`
}
type XMLInterfaceConfig struct {
	Name          string             `xml:"name,attr"`
	Description   string             `xml:"description,attr,omitempty"`
	HostInterface string             `xml:"host-interface,attr,omitempty"`
	MTU           int                `xml:"mtu,attr,omitempty"`
	Aggregate     string             `xml:"aggregate,attr,omitempty"`
	Tunnel        *XMLTunnel         `xml:"tunnel,omitempty"`
	Units         []XMLInterfaceUnit `xml:"unit,omitempty"`
}
type XMLBridgeDomain struct {
	Name     string   `xml:"name,attr"`
	DomainID int      `xml:"domain-id,attr"`
	Members  []string `xml:"interface,omitempty"`
}
type XMLBridgeDomains struct {
	BridgeDomain []XMLBridgeDomain `xml:"bridge-domain"`
}
type XMLInterfaceConfigs struct {
	Interface []XMLInterfaceConfig `xml:"interface"`
}

type XMLBond struct {
	Name    string   `xml:"name,attr"`
	Mode    string   `xml:"mode,attr,omitempty"`
	Members []string `xml:"member"`
	Junos   bool     `xml:"junos,attr,omitempty"`
}
type XMLBonds struct {
	Bond []XMLBond `xml:"bond"`
}

type XMLVRF struct {
	Name  string `xml:"name,attr"`
	Table int    `xml:"table,attr"`
}
type XMLVRFs struct {
	VRF []XMLVRF `xml:"vrf"`
}

type XMLInterfaceVRF struct {
	Interface string `xml:"interface,attr"`
	VRF       string `xml:"vrf,attr"`
}
type XMLInterfaceVRFs struct {
	Assignment []XMLInterfaceVRF `xml:"assignment"`
}

type XMLZoneProtection struct {
	Zone           string   `xml:"zone,attr"`
	MaxSessions    int      `xml:"max-sessions,attr,omitempty"`
	SessionRate    int      `xml:"session-rate,attr,omitempty"`
	SessionBurst   int      `xml:"session-burst,attr,omitempty"`
	PacketRate     int      `xml:"packet-rate,attr,omitempty"`
	PacketBurst    int      `xml:"packet-burst,attr,omitempty"`
	AntiSpoof      bool     `xml:"anti-spoof,attr,omitempty"`
	AllowedSources []string `xml:"allowed-source"`
}
type XMLZoneProtections struct {
	Protection []XMLZoneProtection `xml:"zone-protection"`
}

type XMLIPFIX struct {
	Collector string `xml:"collector,attr"`
	Port      int    `xml:"port,attr"`
	Protocol  string `xml:"protocol,attr,omitempty"`
	SourceID  int    `xml:"source-id,attr,omitempty"`
	Interval  int    `xml:"interval,attr,omitempty"`
}
type XMLSyslog struct {
	Host     string `xml:"host,attr"`
	Port     int    `xml:"port,attr"`
	Protocol string `xml:"protocol,attr,omitempty"`
	Facility string `xml:"facility,attr,omitempty"`
}
type XMLTelemetry struct {
	IPFIX  *XMLIPFIX  `xml:"ipfix,omitempty"`
	Syslog *XMLSyslog `xml:"syslog,omitempty"`
}

type XMLRBACUser struct {
	Name string `xml:"name,attr"`
	Role string `xml:"role,attr"`
}
type XMLRBAC struct {
	Enabled     bool          `xml:"enabled,attr"`
	DefaultRole string        `xml:"default-role,attr,omitempty"`
	Users       []XMLRBACUser `xml:"user"`
}
type XMLAuthServer struct {
	Host    string `xml:"host,attr"`
	Port    int    `xml:"port,attr,omitempty"`
	Secret  string `xml:"secret,attr,omitempty"`
	Timeout int    `xml:"timeout,attr,omitempty"`
}
type XMLAuthMapping struct {
	Name string `xml:"name,attr"`
	Role string `xml:"role,attr"`
}
type XMLRadiusAuth struct {
	Servers    []XMLAuthServer  `xml:"server,omitempty"`
	UserRoles  []XMLAuthMapping `xml:"user-role,omitempty"`
	GroupRoles []XMLAuthMapping `xml:"group-role,omitempty"`
}
type XMLTacacsAuth struct {
	Servers    []XMLAuthServer  `xml:"server,omitempty"`
	UserRoles  []XMLAuthMapping `xml:"user-role,omitempty"`
	GroupRoles []XMLAuthMapping `xml:"group-role,omitempty"`
}
type XMLOIDCProvider struct {
	Name          string           `xml:"name,attr"`
	Issuer        string           `xml:"issuer,attr,omitempty"`
	ClientID      string           `xml:"client-id,attr,omitempty"`
	ClientSecret  string           `xml:"client-secret,attr,omitempty"`
	JWKSURL       string           `xml:"jwks-url,attr,omitempty"`
	UsernameClaim string           `xml:"username-claim,attr,omitempty"`
	GroupsClaim   string           `xml:"groups-claim,attr,omitempty"`
	UserRoles     []XMLAuthMapping `xml:"user-role,omitempty"`
	GroupRoles    []XMLAuthMapping `xml:"group-role,omitempty"`
}
type XMLOIDCAuth struct {
	Providers []XMLOIDCProvider `xml:"provider,omitempty"`
}
type XMLMTLSAuth struct {
	CAFile     string           `xml:"ca,attr,omitempty"`
	CRLFile    string           `xml:"crl,attr,omitempty"`
	UserRoles  []XMLAuthMapping `xml:"user-role,omitempty"`
	GroupRoles []XMLAuthMapping `xml:"group-role,omitempty"`
}
type XMLAPIToken struct {
	Name      string   `xml:"name,attr"`
	Token     string   `xml:"token,attr"`
	Role      string   `xml:"role,attr"`
	Scopes    []string `xml:"scope,omitempty"`
	ExpiresAt string   `xml:"expires-at,attr,omitempty"`
	Revoked   bool     `xml:"revoked,attr,omitempty"`
}
type XMLAuth struct {
	RADIUS    *XMLRadiusAuth `xml:"radius,omitempty"`
	TACACS    *XMLTacacsAuth `xml:"tacacs,omitempty"`
	OIDC      *XMLOIDCAuth   `xml:"oidc,omitempty"`
	MTLS      *XMLMTLSAuth   `xml:"mtls,omitempty"`
	APITokens []XMLAPIToken  `xml:"api-token,omitempty"`
}
type XMLSNMPUser struct {
	Name          string `xml:"name,attr"`
	AuthProtocol  string `xml:"auth-protocol,attr,omitempty"`
	AuthPassword  string `xml:"auth-password,attr,omitempty"`
	PrivProtocol  string `xml:"priv-protocol,attr,omitempty"`
	PrivPassword  string `xml:"priv-password,attr,omitempty"`
	SecurityLevel string `xml:"security-level,attr,omitempty"`
}
type XMLSNMP struct {
	Enabled  bool          `xml:"enabled,attr,omitempty"`
	Listen   string        `xml:"listen,attr,omitempty"`
	EngineID string        `xml:"engine-id,attr,omitempty"`
	Users    []XMLSNMPUser `xml:"user,omitempty"`
}

type XMLApplication struct {
	Name            string `xml:"name,attr"`
	Protocol        string `xml:"protocol,attr"`
	DestinationPort int    `xml:"destination-port,attr,omitempty"`
}
type XMLApplications struct {
	Application []XMLApplication `xml:"application"`
}

type XMLApplicationSet struct {
	Name    string   `xml:"name,attr"`
	Members []string `xml:"member"`
}
type XMLApplicationSets struct {
	Set []XMLApplicationSet `xml:"application-set"`
}

type XMLNATRule struct {
	Name                     string `xml:"name,attr"`
	RuleSet                  string `xml:"rule-set,attr,omitempty"`
	Kind                     string `xml:"kind,attr"`
	FromZone                 string `xml:"from-zone,attr,omitempty"`
	ToZone                   string `xml:"to-zone,attr,omitempty"`
	Protocol                 string `xml:"protocol,attr,omitempty"`
	DestinationPort          int    `xml:"destination-port,attr,omitempty"`
	Application              string `xml:"application,attr,omitempty"`
	SourceAddress            string `xml:"source-address,attr,omitempty"`
	SourceAddressBook        string `xml:"source-address-book,attr,omitempty"`
	DestinationAddress       string `xml:"destination-address,attr,omitempty"`
	DestinationAddressBook   string `xml:"destination-address-book,attr,omitempty"`
	TranslateSource          string `xml:"translate-source,attr,omitempty"`
	TranslateSourcePool      string `xml:"translate-source-pool,attr,omitempty"`
	TranslateSourceInterface bool   `xml:"translate-source-interface,attr,omitempty"`
	TranslateDestination     string `xml:"translate-destination,attr,omitempty"`
	TranslateDestinationPool string `xml:"translate-destination-pool,attr,omitempty"`
	TranslatePort            int    `xml:"translate-port,attr,omitempty"`
	PortRangeStart           int    `xml:"port-range-start,attr,omitempty"`
	PortRangeEnd             int    `xml:"port-range-end,attr,omitempty"`
	InternalZone             string `xml:"internal-zone,attr,omitempty"`
	ExternalZone             string `xml:"external-zone,attr,omitempty"`
	InternalAddress          string `xml:"internal-address,attr,omitempty"`
	ExternalAddress          string `xml:"external-address,attr,omitempty"`
}
type XMLNATRules struct {
	Rule []XMLNATRule `xml:"nat-rule"`
}
type XMLNATPool struct {
	Name           string   `xml:"name,attr"`
	Addresses      []string `xml:"address"`
	PortRangeStart int      `xml:"port-range-start,attr,omitempty"`
	PortRangeEnd   int      `xml:"port-range-end,attr,omitempty"`
}
type XMLNATPools struct {
	Pool []XMLNATPool `xml:"nat-pool"`
}
type XMLNATRuleSet struct {
	Kind     string `xml:"kind,attr"`
	Name     string `xml:"name,attr"`
	FromZone string `xml:"from-zone,attr,omitempty"`
	ToZone   string `xml:"to-zone,attr,omitempty"`
}
type XMLNATRuleSets struct {
	RuleSet []XMLNATRuleSet `xml:"rule-set"`
}
type XMLScreenProfile struct {
	Name                   string `xml:"name,attr"`
	TCPSynFlood            bool   `xml:"tcp-syn-flood,attr,omitempty"`
	TCPSynFloodAttack      int    `xml:"tcp-syn-flood-attack,attr,omitempty"`
	TCPSynFloodSource      int    `xml:"tcp-syn-flood-source,attr,omitempty"`
	TCPSynFloodDestination int    `xml:"tcp-syn-flood-destination,attr,omitempty"`
	TCPSynFloodTimeout     int    `xml:"tcp-syn-flood-timeout,attr,omitempty"`
	TCPLand                bool   `xml:"tcp-land,attr,omitempty"`
	TCPWinNuke             bool   `xml:"tcp-winnuke,attr,omitempty"`
	TCPSync                bool   `xml:"tcp-sync,attr,omitempty"`
	ICMPPingOfDeath        bool   `xml:"icmp-ping-of-death,attr,omitempty"`
	ICMPIPSweep            bool   `xml:"icmp-ip-sweep,attr,omitempty"`
	ICMPIPSweepThreshold   int    `xml:"icmp-ip-sweep-threshold,attr,omitempty"`
	ICMPFragment           bool   `xml:"icmp-fragment,attr,omitempty"`
	ICMPLarge              bool   `xml:"icmp-large,attr,omitempty"`
	UDPFlood               bool   `xml:"udp-flood,attr,omitempty"`
	UDPFloodThreshold      int    `xml:"udp-flood-threshold,attr,omitempty"`
	IPSourceRouteOption    bool   `xml:"ip-source-route-option,attr,omitempty"`
	IPTearDrop             bool   `xml:"ip-tear-drop,attr,omitempty"`
	IPUnknownProtocol      bool   `xml:"ip-unknown-protocol,attr,omitempty"`
	IPSpoofing             bool   `xml:"ip-spoofing,attr,omitempty"`
}
type XMLScreenProfiles struct {
	Profile []XMLScreenProfile `xml:"profile"`
}
type XMLZoneScreen struct {
	Zone    string `xml:"zone,attr"`
	Profile string `xml:"profile,attr"`
}
type XMLZoneScreens struct {
	Screen []XMLZoneScreen `xml:"screen"`
}
type XMLZoneHostInbound struct {
	Zone           string   `xml:"zone,attr"`
	SystemServices []string `xml:"system-service"`
	Protocols      []string `xml:"protocol"`
}
type XMLZoneHostInbounds struct {
	Zone []XMLZoneHostInbound `xml:"zone-entry"`
}

type XMLIPsecSelector struct {
	Local  string `xml:"local,attr"`
	Remote string `xml:"remote,attr"`
}
type XMLIPsecProfile struct {
	Name                  string             `xml:"name,attr"`
	Zone                  string             `xml:"zone,attr"`
	Interface             string             `xml:"interface,attr"`
	LocalAddress          string             `xml:"local-address,attr"`
	RemoteAddress         string             `xml:"remote-address,attr"`
	LocalID               string             `xml:"local-id,attr,omitempty"`
	RemoteID              string             `xml:"remote-id,attr,omitempty"`
	LocalTrafficSelector  string             `xml:"local-subnet,attr"`
	RemoteTrafficSelector string             `xml:"remote-subnet,attr"`
	TrafficSelectors      []XMLIPsecSelector `xml:"traffic-selector,omitempty"`
	PreSharedKey          string             `xml:"pre-shared-key,attr"`
	AuthMethod            string             `xml:"auth-method,attr,omitempty"`
	CertificateFile       string             `xml:"certificate,attr,omitempty"`
	DisableNATTraversal   bool               `xml:"disable-nat-traversal,attr,omitempty"`
	UDPEncapsulation      bool               `xml:"udp-encapsulation,attr,omitempty"`
	Protocol              string             `xml:"protocol,attr,omitempty"`
	PortRangeStart        int                `xml:"port-range-start,attr,omitempty"`
	PortRangeEnd          int                `xml:"port-range-end,attr,omitempty"`
	Initiator             bool               `xml:"initiator,attr,omitempty"`
}
type XMLIPsecProfiles struct {
	LocalKey string            `xml:"local-key,attr,omitempty"`
	Profile  []XMLIPsecProfile `xml:"ipsec-profile"`
}
type XMLIKEProposal struct {
	Name                string `xml:"name,attr"`
	EncryptionAlgorithm string `xml:"encryption-algorithm,attr,omitempty"`
	HashAlgorithm       string `xml:"hash-algorithm,attr,omitempty"`
	DHGroup             string `xml:"dh-group,attr,omitempty"`
	LifetimeSeconds     int    `xml:"lifetime-seconds,attr,omitempty"`
}
type XMLIKEProposals struct {
	Proposal []XMLIKEProposal `xml:"ike-proposal"`
}
type XMLIKEPolicy struct {
	Name            string   `xml:"name,attr"`
	Proposals       []string `xml:"proposal,omitempty"`
	PreSharedKey    string   `xml:"pre-shared-key,attr,omitempty"`
	AuthMethod      string   `xml:"auth-method,attr,omitempty"`
	CertificateFile string   `xml:"certificate,attr,omitempty"`
}
type XMLIKEPolicies struct {
	Policy []XMLIKEPolicy `xml:"ike-policy"`
}
type XMLIKEGateway struct {
	Name                string `xml:"name,attr"`
	Policy              string `xml:"policy,attr,omitempty"`
	LocalAddress        string `xml:"local-address,attr,omitempty"`
	RemoteAddress       string `xml:"remote-address,attr,omitempty"`
	LocalInterface      string `xml:"local-interface,attr,omitempty"`
	LocalID             string `xml:"local-id,attr,omitempty"`
	RemoteID            string `xml:"remote-id,attr,omitempty"`
	DisableNATTraversal bool   `xml:"disable-nat-traversal,attr,omitempty"`
	UDPEncapsulation    bool   `xml:"udp-encapsulation,attr,omitempty"`
	Initiator           bool   `xml:"initiator,attr,omitempty"`
}
type XMLIKEGateways struct {
	Gateway []XMLIKEGateway `xml:"ike-gateway"`
}
type XMLIPsecProposal struct {
	Name                    string `xml:"name,attr"`
	Protocol                string `xml:"protocol,attr,omitempty"`
	EncryptionAlgorithm     string `xml:"encryption-algorithm,attr,omitempty"`
	AuthenticationAlgorithm string `xml:"authentication-algorithm,attr,omitempty"`
	LifetimeSeconds         int    `xml:"lifetime-seconds,attr,omitempty"`
}
type XMLIPsecProposals struct {
	Proposal []XMLIPsecProposal `xml:"ipsec-proposal"`
}
type XMLIPsecPolicy struct {
	Name                  string   `xml:"name,attr"`
	Proposals             []string `xml:"proposal,omitempty"`
	PerfectForwardSecrecy string   `xml:"perfect-forward-secrecy,attr,omitempty"`
}
type XMLIPsecPolicies struct {
	Policy []XMLIPsecPolicy `xml:"ipsec-policy"`
}
type XMLIPsecVPN struct {
	Name             string             `xml:"name,attr"`
	BindInterface    string             `xml:"bind-interface,attr,omitempty"`
	Gateway          string             `xml:"gateway,attr,omitempty"`
	IPsecPolicy      string             `xml:"ipsec-policy,attr,omitempty"`
	Zone             string             `xml:"zone,attr,omitempty"`
	TrafficSelectors []XMLIPsecSelector `xml:"traffic-selector,omitempty"`
	Protocol         string             `xml:"protocol,attr,omitempty"`
	PortRangeStart   int                `xml:"port-range-start,attr,omitempty"`
	PortRangeEnd     int                `xml:"port-range-end,attr,omitempty"`
	Initiator        bool               `xml:"initiator,attr,omitempty"`
}
type XMLIPsecVPNs struct {
	VPN []XMLIPsecVPN `xml:"ipsec-vpn"`
}
type XMLIKERemoteAccess struct {
	Name          string `xml:"name,attr"`
	Gateway       string `xml:"gateway,attr"`
	IPsecPolicy   string `xml:"ipsec-policy,attr"`
	RemoteAddress string `xml:"remote-address,attr,omitempty"`
	ClientID      string `xml:"client-id,attr,omitempty"`
	ClientAddress string `xml:"client-address,attr"`
	LocalSubnet   string `xml:"local-subnet,attr"`
	Zone          string `xml:"zone,attr"`
	PreSharedKey  string `xml:"pre-shared-key,attr,omitempty"`
	Revoked       bool   `xml:"revoked,attr,omitempty"`
	Disabled      bool   `xml:"disabled,attr,omitempty"`
}
type XMLIKERemoteAccesses struct {
	RemoteAccess []XMLIKERemoteAccess `xml:"ike-remote-access"`
}
type XMLWireGuardPeer struct {
	Name         string   `xml:"name,attr"`
	PublicKey    string   `xml:"public-key,attr"`
	Endpoint     string   `xml:"endpoint,attr"`
	EndpointPort int      `xml:"port,attr,omitempty"`
	AllowedIPs   []string `xml:"allowed-ip,omitempty"`
	PreSharedKey string   `xml:"preshared-key,attr,omitempty"`
	Keepalive    int      `xml:"keepalive,attr,omitempty"`
	Revoked      bool     `xml:"revoked,attr,omitempty"`
	Disabled     bool     `xml:"disabled,attr,omitempty"`
}
type XMLWireGuardInterface struct {
	Name          string             `xml:"name,attr"`
	ListenPort    int                `xml:"listen-port,attr"`
	PrivateKey    string             `xml:"private-key,attr"`
	SourceAddress string             `xml:"source-address,attr"`
	Address       string             `xml:"address,attr"`
	Zone          string             `xml:"zone,attr"`
	MTU           int                `xml:"mtu,attr,omitempty"`
	Disabled      bool               `xml:"disabled,attr,omitempty"`
	Peers         []XMLWireGuardPeer `xml:"peer,omitempty"`
}
type XMLWireGuardInterfaces struct {
	Interface []XMLWireGuardInterface `xml:"wireguard-interface"`
}
type XMLNAT64Pool struct {
	Start string `xml:"start,attr"`
	End   string `xml:"end,attr,omitempty"`
}
type XMLNAT64BIB struct {
	Name     string `xml:"name,attr"`
	IPv6     string `xml:"ipv6,attr"`
	IPv6Port int    `xml:"ipv6-port,attr,omitempty"`
	IPv4     string `xml:"ipv4,attr"`
	IPv4Port int    `xml:"ipv4-port,attr,omitempty"`
	Protocol string `xml:"protocol,attr"`
}
type XMLNAT64 struct {
	Prefix           string         `xml:"prefix,attr,omitempty"`
	Pools            []XMLNAT64Pool `xml:"pool,omitempty"`
	InsideInterface  string         `xml:"inside-interface,attr,omitempty"`
	OutsideInterface string         `xml:"outside-interface,attr,omitempty"`
	StaticBIB        []XMLNAT64BIB  `xml:"static-bib,omitempty"`
	DNS64            bool           `xml:"dns64,attr,omitempty"`
}
type XMLNPTv6Binding struct {
	Name      string `xml:"name,attr"`
	Interface string `xml:"interface,attr"`
	Internal  string `xml:"internal,attr"`
	External  string `xml:"external,attr"`
}
type XMLNPTv6Bindings struct {
	Binding []XMLNPTv6Binding `xml:"nptv6-binding"`
}
type XMLCGNATRule struct {
	Name         string `xml:"name,attr"`
	InsidePrefix string `xml:"inside-prefix,attr"`
	OutsideStart string `xml:"outside-start,attr"`
	OutsideEnd   string `xml:"outside-end,attr,omitempty"`
	BlockSize    int    `xml:"block-size,attr"`
	FromZone     string `xml:"from-zone,attr,omitempty"`
	ToZone       string `xml:"to-zone,attr,omitempty"`
}
type XMLCGNATRules struct {
	Rule []XMLCGNATRule `xml:"cgnat-rule"`
}

type XMLPolicy struct {
	Name                   string   `xml:"name,attr"`
	FromZone               string   `xml:"from-zone,attr"`
	ToZone                 string   `xml:"to-zone,attr"`
	Protocol               string   `xml:"protocol,attr,omitempty"`
	DestinationPort        int      `xml:"destination-port,attr,omitempty"`
	Application            string   `xml:"application,attr,omitempty"`
	SourceAddress          string   `xml:"source-address,attr,omitempty"`
	SourceAddressBook      string   `xml:"source-address-book,attr,omitempty"`
	DestinationAddress     string   `xml:"destination-address,attr,omitempty"`
	DestinationAddressBook string   `xml:"destination-address-book,attr,omitempty"`
	SourceAddressRefs      []string `xml:"source-address-ref"`
	DestinationAddressRefs []string `xml:"destination-address-ref"`
	DynamicApplications    []string `xml:"dynamic-application"`
	Description            string   `xml:"description,attr,omitempty"`
	SchedulerName          string   `xml:"scheduler-name,attr,omitempty"`
	LogSessionInit         bool     `xml:"log-session-init,attr,omitempty"`
	LogSessionClose        bool     `xml:"log-session-close,attr,omitempty"`
	Action                 string   `xml:"action,attr"`
	Inspect                bool     `xml:"inspect,attr,omitempty"`
	Inactive               bool     `xml:"inactive,attr,omitempty"`
}
type XMLPolicies struct {
	Policy []XMLPolicy `xml:"policy"`
}

type XMLFlow struct {
	SessionLimit   int `xml:"session-limit,attr"`
	TCPEstablished int `xml:"tcp-established,attr"`
	TCPUnreplied   int `xml:"tcp-unreplied,attr"`
	UDPTimeout     int `xml:"udp-timeout,attr"`
	ICMPTimeout    int `xml:"icmp-timeout,attr"`
}

// ConfigToXML converts a configuration into its NETCONF XML representation.
func ConfigToXML(c config.Config) XMLConfig {
	x := XMLConfig{
		Hostname: c.Hostname,
		Suricata: XMLSuricata{
			Enabled: c.Suricata.Enabled, EveLog: c.Suricata.EveLog,
			BlockAlerts: c.Suricata.BlockAlerts, BlockTimeout: c.Suricata.BlockTimeout,
			Mode: c.Suricata.Mode, FailurePolicy: c.Suricata.FailurePolicy,
			InspectionTimeout: c.Suricata.InspectionTimeout,
			VerdictSocket:     c.Suricata.VerdictSocket,
			VerdictCommand:    c.Suricata.VerdictCommand,
		},
		Flow: XMLFlow{
			SessionLimit:   c.Flow.SessionLimit,
			TCPEstablished: c.Flow.TCPEstablished,
			TCPUnreplied:   c.Flow.TCPUnreplied,
			UDPTimeout:     c.Flow.UDPTimeout,
			ICMPTimeout:    c.Flow.ICMPTimeout,
		},
	}
	if c.Management != nil && len(c.Management.AllowedSources) > 0 {
		x.Management = &XMLManagement{AllowedSources: append([]string(nil), c.Management.AllowedSources...)}
	}
	x.Zones.Zone = append([]string(nil), c.Zones...)
	sort.Strings(x.Zones.Zone)

	keys := make([]string, 0, len(c.Interfaces))
	for k := range c.Interfaces {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		x.Interfaces.Interface = append(x.Interfaces.Interface, XMLInterface{Name: k, Zone: c.Interfaces[k]})
	}

	keys = keys[:0]
	for k := range c.AddressBooks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		book := XMLAddressBook{Name: k}
		book.Addresses = append(book.Addresses, c.AddressBooks[k]...)
		sort.Strings(book.Addresses)
		x.AddressBooks.Book = append(x.AddressBooks.Book, book)
	}

	keys = keys[:0]
	for k := range c.NamedAddresses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := c.NamedAddresses[k]
		x.NamedAddresses.Address = append(x.NamedAddresses.Address, XMLNamedAddress{
			Name: k, Addresses: append([]string(nil), a.Addresses...), DNSNames: append([]string(nil), a.DNSNames...),
		})
	}
	keys = keys[:0]
	for k := range c.AddressSets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		x.AddressSets.Set = append(x.AddressSets.Set, XMLAddressSet{Name: k, Members: append([]string(nil), c.AddressSets[k].Members...)})
	}
	keys = keys[:0]
	for k := range c.Schedules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sch := c.Schedules[k]
		x.Schedules.Schedule = append(x.Schedules.Schedule, XMLSchedule{
			Name: k, StartTime: sch.StartTime, EndTime: sch.EndTime, Days: append([]string(nil), sch.Days...),
		})
	}

	keys = keys[:0]
	for k := range c.VLANs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := c.VLANs[k]
		x.VLANs.VLAN = append(x.VLANs.VLAN, XMLVLAN{Name: k, Parent: v.Parent, ID: v.ID, Unit: v.Unit, Junos: v.Junos})
	}
	keys = keys[:0]
	for k := range c.InterfaceConfigs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ic := c.InterfaceConfigs[k]
		if ic == nil {
			continue
		}
		xc := XMLInterfaceConfig{
			Name: k, Description: ic.Description, HostInterface: ic.HostInterface,
			MTU: ic.MTU, Aggregate: ic.Aggregate,
		}
		if ic.Tunnel != nil {
			xc.Tunnel = &XMLTunnel{Source: ic.Tunnel.Source, Destination: ic.Tunnel.Destination, Protocol: ic.Tunnel.Protocol}
		}
		nums := make([]int, 0, len(ic.Units))
		for n := range ic.Units {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			u := ic.Units[n]
			if u == nil {
				continue
			}
			xu := XMLInterfaceUnit{
				Number: n, VLANID: u.VLANID, Zone: u.Zone, VRF: u.VRF,
				IPv4: append([]string(nil), u.Families["inet"]...),
				IPv6: append([]string(nil), u.Families["inet6"]...),
			}
			sort.Strings(xu.IPv4)
			sort.Strings(xu.IPv6)
			xc.Units = append(xc.Units, xu)
		}
		x.InterfaceConfigs.Interface = append(x.InterfaceConfigs.Interface, xc)
	}
	keys = keys[:0]
	for _, name := range sortedMapKeysGeneric(c.BridgeDomains) {
		bd := c.BridgeDomains[name]
		if bd != nil {
			x.BridgeDomains.BridgeDomain = append(x.BridgeDomains.BridgeDomain, XMLBridgeDomain{Name: name, DomainID: bd.DomainID, Members: append([]string(nil), bd.Members...)})
		}
	}
	for k := range c.Bonds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := c.Bonds[k]
		x.Bonds.Bond = append(x.Bonds.Bond, XMLBond{Name: k, Mode: b.Mode, Members: append([]string(nil), b.Members...), Junos: b.Junos})
	}
	keys = keys[:0]
	for k := range c.VRFs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		x.VRFs.VRF = append(x.VRFs.VRF, XMLVRF{Name: k, Table: c.VRFs[k].Table})
	}
	keys = keys[:0]
	for k := range c.InterfaceVRFs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		x.InterfaceVRFs.Assignment = append(x.InterfaceVRFs.Assignment, XMLInterfaceVRF{Interface: k, VRF: c.InterfaceVRFs[k]})
	}

	keys = keys[:0]
	for k := range c.ZoneProtections {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := c.ZoneProtections[k]
		x.ZoneProtections.Protection = append(x.ZoneProtections.Protection, XMLZoneProtection{
			Zone: k, MaxSessions: p.MaxSessions, SessionRate: p.SessionRate, SessionBurst: p.SessionBurst,
			PacketRate: p.PacketRate, PacketBurst: p.PacketBurst, AntiSpoof: p.AntiSpoof,
			AllowedSources: append([]string(nil), p.AllowedSources...),
		})
	}

	if c.Telemetry != nil {
		xt := &XMLTelemetry{}
		if p := c.Telemetry.IPFIX; p != nil {
			xt.IPFIX = &XMLIPFIX{Collector: p.Collector, Port: p.Port, Protocol: p.Protocol, SourceID: p.SourceID, Interval: p.Interval}
		}
		if s := c.Telemetry.Syslog; s != nil {
			xt.Syslog = &XMLSyslog{Host: s.Host, Port: s.Port, Protocol: s.Protocol, Facility: s.Facility}
		}
		x.Telemetry = xt
	}

	if c.RBAC != nil {
		xr := &XMLRBAC{Enabled: c.RBAC.Enabled, DefaultRole: c.RBAC.DefaultRole}
		keys = keys[:0]
		for u := range c.RBAC.Users {
			keys = append(keys, u)
		}
		sort.Strings(keys)
		for _, u := range keys {
			xr.Users = append(xr.Users, XMLRBACUser{Name: u, Role: c.RBAC.Users[u]})
		}
		x.RBAC = xr
	}
	if len(c.LogicalSystems) > 0 {
		x.LogicalSystems = &XMLLogicalSystems{}
		for _, name := range c.LogicalSystemNames() {
			x.LogicalSystems.Systems = append(x.LogicalSystems.Systems, XMLLogicalSystem{Name: name})
		}
	}
	if len(c.SecurityProfiles) > 0 {
		x.SecurityProfiles = &XMLSecurityProfiles{}
		for _, name := range sortedMapKeysGeneric(c.SecurityProfiles) {
			p := c.SecurityProfiles[name]
			xp := XMLSecurityProfile{Name: name, Root: p.Root, LogicalSystems: append([]string(nil), p.LogicalSystems...)}
			for _, resource := range sortedMapKeysGeneric(p.Limits) {
				xp.Limits = append(xp.Limits, XMLResourceLimit{Resource: resource, Maximum: p.Limits[resource].Maximum, Reserved: p.Limits[resource].Reserved})
			}
			x.SecurityProfiles.Profiles = append(x.SecurityProfiles.Profiles, xp)
		}
	}
	if c.Login != nil {
		x.Login = &XMLLogin{}
		for _, name := range sortedMapKeysGeneric(c.Login.Classes) {
			x.Login.Classes = append(x.Login.Classes, XMLLoginClass{Name: name, LogicalSystem: c.Login.Classes[name].LogicalSystem})
		}
		for _, name := range sortedMapKeysGeneric(c.Login.Users) {
			x.Login.Users = append(x.Login.Users, XMLLoginUser{Name: name, Class: c.Login.Users[name]})
		}
	}
	if c.Auth != nil {
		xa := &XMLAuth{}
		serverList := func(list []config.AuthServer) []XMLAuthServer {
			out := make([]XMLAuthServer, 0, len(list))
			for _, s := range list {
				out = append(out, XMLAuthServer{Host: s.Host, Port: s.Port, Secret: s.Secret, Timeout: s.Timeout})
			}
			return out
		}
		mappingList := func(m map[string]string) []XMLAuthMapping {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out := make([]XMLAuthMapping, 0, len(keys))
			for _, k := range keys {
				out = append(out, XMLAuthMapping{Name: k, Role: m[k]})
			}
			return out
		}
		if c.Auth.RADIUS != nil {
			xa.RADIUS = &XMLRadiusAuth{Servers: serverList(c.Auth.RADIUS.Servers), UserRoles: mappingList(c.Auth.RADIUS.UserRoles), GroupRoles: mappingList(c.Auth.RADIUS.GroupRoles)}
		}
		if c.Auth.TACACS != nil {
			xa.TACACS = &XMLTacacsAuth{Servers: serverList(c.Auth.TACACS.Servers), UserRoles: mappingList(c.Auth.TACACS.UserRoles), GroupRoles: mappingList(c.Auth.TACACS.GroupRoles)}
		}
		if c.Auth.OIDC != nil {
			xo := &XMLOIDCAuth{}
			for _, name := range sortedMapKeysGeneric(c.Auth.OIDC.Providers) {
				p := c.Auth.OIDC.Providers[name]
				if p == nil {
					continue
				}
				xo.Providers = append(xo.Providers, XMLOIDCProvider{Name: name, Issuer: p.Issuer, ClientID: p.ClientID, ClientSecret: p.ClientSecret, JWKSURL: p.JWKSURL, UsernameClaim: p.UsernameClaim, GroupsClaim: p.GroupsClaim, UserRoles: mappingList(p.UserRoles), GroupRoles: mappingList(p.GroupRoles)})
			}
			xa.OIDC = xo
		}
		if c.Auth.MTLS != nil {
			xa.MTLS = &XMLMTLSAuth{CAFile: c.Auth.MTLS.CAFile, CRLFile: c.Auth.MTLS.CRLFile, UserRoles: mappingList(c.Auth.MTLS.UserRoles), GroupRoles: mappingList(c.Auth.MTLS.GroupRoles)}
		}
		for _, name := range sortedMapKeysGeneric(c.Auth.APITokens) {
			t := c.Auth.APITokens[name]
			if t != nil {
				xa.APITokens = append(xa.APITokens, XMLAPIToken{Name: name, Token: t.Token, Role: t.Role, Scopes: append([]string(nil), t.Scopes...), ExpiresAt: t.ExpiresAt, Revoked: t.Revoked})
			}
		}
		x.Auth = xa
	}
	if c.SNMP != nil {
		xs := &XMLSNMP{Enabled: c.SNMP.Enabled, Listen: c.SNMP.Listen, EngineID: c.SNMP.EngineID}
		for _, name := range sortedMapKeysGeneric(c.SNMP.Users) {
			u := c.SNMP.Users[name]
			if u != nil {
				xs.Users = append(xs.Users, XMLSNMPUser{Name: name, AuthProtocol: u.AuthProtocol, AuthPassword: u.AuthPassword, PrivProtocol: u.PrivProtocol, PrivPassword: u.PrivPassword, SecurityLevel: u.SecurityLevel})
			}
		}
		x.SNMP = xs
	}

	keys = keys[:0]
	for k := range c.Applications {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		app := c.Applications[k]
		x.Applications.Application = append(x.Applications.Application, XMLApplication{Name: k, Protocol: app.Protocol, DestinationPort: app.DestinationPort})
	}

	keys = keys[:0]
	for k := range c.ApplicationSets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		set := c.ApplicationSets[k]
		members := append([]string(nil), set.Members...)
		sort.Strings(members)
		x.AppSets.Set = append(x.AppSets.Set, XMLApplicationSet{Name: k, Members: members})
	}

	for _, name := range sortedMapKeysGeneric(c.NATPools) {
		pool := c.NATPools[name]
		x.NATPools.Pool = append(x.NATPools.Pool, XMLNATPool{Name: name, Addresses: append([]string(nil), pool.Addresses...), PortRangeStart: pool.PortRangeStart, PortRangeEnd: pool.PortRangeEnd})
	}
	for _, name := range sortedMapKeysGeneric(c.NATRuleSets) {
		rs := c.NATRuleSets[name]
		if rs == nil {
			continue
		}
		x.NATRuleSets.RuleSet = append(x.NATRuleSets.RuleSet, XMLNATRuleSet{Kind: rs.Kind, Name: rs.Name, FromZone: rs.FromZone, ToZone: rs.ToZone})
	}
	for _, n := range c.NATRules {
		x.NATRules.Rule = append(x.NATRules.Rule, XMLNATRule{
			Name: n.Name, RuleSet: n.RuleSet, Kind: n.Kind, FromZone: n.FromZone, ToZone: n.ToZone,
			Protocol: n.Protocol, DestinationPort: n.DestinationPort, Application: n.Application,
			SourceAddress: n.SourceAddress, SourceAddressBook: n.SourceAddressBook,
			DestinationAddress: n.DestinationAddress, DestinationAddressBook: n.DestinationAddressBook,
			TranslateSource: n.TranslateSource, TranslateSourcePool: n.TranslateSourcePool, TranslateDestination: n.TranslateDestination,
			TranslateSourceInterface: n.TranslateSourceInterface,
			TranslateDestinationPool: n.TranslateDestinationPool,
			TranslatePort:            n.TranslatePort, PortRangeStart: n.PortRangeStart, PortRangeEnd: n.PortRangeEnd,
			InternalZone: n.InternalZone, ExternalZone: n.ExternalZone,
			InternalAddress: n.InternalAddress, ExternalAddress: n.ExternalAddress,
		})
	}
	for _, name := range sortedMapKeysGeneric(c.ScreenProfiles) {
		sp := c.ScreenProfiles[name]
		if sp == nil {
			continue
		}
		x.ScreenProfiles.Profile = append(x.ScreenProfiles.Profile, XMLScreenProfile{
			Name:        name,
			TCPSynFlood: sp.TCPSynFlood, TCPSynFloodAttack: sp.TCPSynFloodAttack,
			TCPSynFloodSource: sp.TCPSynFloodSource, TCPSynFloodDestination: sp.TCPSynFloodDestination,
			TCPSynFloodTimeout: sp.TCPSynFloodTimeout,
			TCPLand:            sp.TCPLand, TCPWinNuke: sp.TCPWinNuke, TCPSync: sp.TCPSync,
			ICMPPingOfDeath: sp.ICMPPingOfDeath, ICMPIPSweep: sp.ICMPIPSweep,
			ICMPIPSweepThreshold: sp.ICMPIPSweepThreshold, ICMPFragment: sp.ICMPFragment,
			ICMPLarge: sp.ICMPLarge, UDPFlood: sp.UDPFlood, UDPFloodThreshold: sp.UDPFloodThreshold,
			IPSourceRouteOption: sp.IPSourceRouteOption, IPTearDrop: sp.IPTearDrop,
			IPUnknownProtocol: sp.IPUnknownProtocol, IPSpoofing: sp.IPSpoofing,
		})
	}
	for _, zone := range sortedMapKeysGeneric(c.ZoneScreens) {
		x.ZoneScreens.Screen = append(x.ZoneScreens.Screen, XMLZoneScreen{Zone: zone, Profile: c.ZoneScreens[zone]})
	}
	for _, zone := range sortedMapKeysGeneric(c.ZoneHostInbound) {
		h := c.ZoneHostInbound[zone]
		x.ZoneHostInbound.Zone = append(x.ZoneHostInbound.Zone, XMLZoneHostInbound{
			Zone: zone, SystemServices: append([]string(nil), h.SystemServices...), Protocols: append([]string(nil), h.Protocols...),
		})
	}
	x.IPsecLocalKey = c.IPsecLocalKey
	x.IPsecProfiles.LocalKey = c.IPsecLocalKey
	for _, p := range c.IPsecProfiles {
		xp := XMLIPsecProfile{
			Name: p.Name, Zone: p.Zone, Interface: p.Interface,
			LocalAddress: p.LocalAddress, RemoteAddress: p.RemoteAddress,
			LocalID: p.LocalID, RemoteID: p.RemoteID,
			LocalTrafficSelector: p.LocalTrafficSelector, RemoteTrafficSelector: p.RemoteTrafficSelector,
			PreSharedKey: p.PreSharedKey, AuthMethod: p.AuthMethod, CertificateFile: p.CertificateFile,
			DisableNATTraversal: p.DisableNATTraversal, UDPEncapsulation: p.UDPEncapsulation,
			Protocol:       p.Protocol,
			PortRangeStart: p.PortRangeStart, PortRangeEnd: p.PortRangeEnd, Initiator: p.Initiator,
		}
		for _, sel := range p.TrafficSelectors {
			xp.TrafficSelectors = append(xp.TrafficSelectors, XMLIPsecSelector{Local: sel.Local, Remote: sel.Remote})
		}
		x.IPsecProfiles.Profile = append(x.IPsecProfiles.Profile, xp)
	}
	for _, name := range sortedMapKeysGeneric(c.IKEProposals) {
		p := c.IKEProposals[name]
		if p != nil {
			x.IKEProposals.Proposal = append(x.IKEProposals.Proposal, XMLIKEProposal{Name: name, EncryptionAlgorithm: p.EncryptionAlgorithm, HashAlgorithm: p.HashAlgorithm, DHGroup: p.DHGroup, LifetimeSeconds: p.LifetimeSeconds})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.IKEPolicies) {
		p := c.IKEPolicies[name]
		if p != nil {
			x.IKEPolicies.Policy = append(x.IKEPolicies.Policy, XMLIKEPolicy{Name: name, Proposals: append([]string(nil), p.Proposals...), PreSharedKey: p.PreSharedKey, AuthMethod: p.AuthMethod, CertificateFile: p.CertificateFile})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.IKEGateways) {
		g := c.IKEGateways[name]
		if g != nil {
			x.IKEGateways.Gateway = append(x.IKEGateways.Gateway, XMLIKEGateway{Name: name, Policy: g.Policy, LocalAddress: g.LocalAddress, RemoteAddress: g.RemoteAddress, LocalInterface: g.LocalInterface, LocalID: g.LocalID, RemoteID: g.RemoteID, DisableNATTraversal: g.DisableNATTraversal, UDPEncapsulation: g.UDPEncapsulation, Initiator: g.Initiator})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.IPsecProposals) {
		p := c.IPsecProposals[name]
		if p != nil {
			x.IPsecProposals.Proposal = append(x.IPsecProposals.Proposal, XMLIPsecProposal{Name: name, Protocol: p.Protocol, EncryptionAlgorithm: p.EncryptionAlgorithm, AuthenticationAlgorithm: p.AuthenticationAlgorithm, LifetimeSeconds: p.LifetimeSeconds})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.IPsecPolicies) {
		p := c.IPsecPolicies[name]
		if p != nil {
			x.IPsecPolicies.Policy = append(x.IPsecPolicies.Policy, XMLIPsecPolicy{Name: name, Proposals: append([]string(nil), p.Proposals...), PerfectForwardSecrecy: p.PerfectForwardSecrecy})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.IPsecVPNs) {
		v := c.IPsecVPNs[name]
		if v == nil {
			continue
		}
		xv := XMLIPsecVPN{Name: name, BindInterface: v.BindInterface, Gateway: v.Gateway, IPsecPolicy: v.IPsecPolicy, Zone: v.Zone, Protocol: v.Protocol, PortRangeStart: v.PortRangeStart, PortRangeEnd: v.PortRangeEnd, Initiator: v.Initiator}
		for _, sel := range v.TrafficSelectors {
			xv.TrafficSelectors = append(xv.TrafficSelectors, XMLIPsecSelector{Local: sel.Local, Remote: sel.Remote})
		}
		x.IPsecVPNs.VPN = append(x.IPsecVPNs.VPN, xv)
	}
	for _, name := range sortedMapKeysGeneric(c.IKERemoteAccesses) {
		ra := c.IKERemoteAccesses[name]
		if ra != nil {
			x.IKERemoteAccesses.RemoteAccess = append(x.IKERemoteAccesses.RemoteAccess, XMLIKERemoteAccess{Name: name, Gateway: ra.Gateway, IPsecPolicy: ra.IPsecPolicy, RemoteAddress: ra.RemoteAddress, ClientID: ra.ClientID, ClientAddress: ra.ClientAddress, LocalSubnet: ra.LocalSubnet, Zone: ra.Zone, PreSharedKey: ra.PreSharedKey, Revoked: ra.Revoked, Disabled: ra.Disabled})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.WireGuardInterfaces) {
		wg := c.WireGuardInterfaces[name]
		if wg == nil {
			continue
		}
		xw := XMLWireGuardInterface{Name: name, ListenPort: wg.ListenPort, PrivateKey: wg.PrivateKey, SourceAddress: wg.SourceAddress, Address: wg.Address, Zone: wg.Zone, MTU: wg.MTU, Disabled: wg.Disabled}
		for _, pname := range sortedMapKeysGeneric(wg.Peers) {
			peer := wg.Peers[pname]
			if peer != nil {
				xw.Peers = append(xw.Peers, XMLWireGuardPeer{Name: pname, PublicKey: peer.PublicKey, Endpoint: peer.Endpoint, EndpointPort: peer.EndpointPort, AllowedIPs: append([]string(nil), peer.AllowedIPs...), PreSharedKey: peer.PreSharedKey, Keepalive: peer.Keepalive, Revoked: peer.Revoked, Disabled: peer.Disabled})
			}
		}
		x.WireGuardInterfaces.Interface = append(x.WireGuardInterfaces.Interface, xw)
	}
	if c.NAT64 != nil {
		xn := &XMLNAT64{Prefix: c.NAT64.Prefix, InsideInterface: c.NAT64.InsideInterface, OutsideInterface: c.NAT64.OutsideInterface, DNS64: c.NAT64.DNS64}
		for _, pool := range c.NAT64.Pools {
			xn.Pools = append(xn.Pools, XMLNAT64Pool{Start: pool.Start, End: pool.End})
		}
		for _, bib := range c.NAT64.StaticBIB {
			xn.StaticBIB = append(xn.StaticBIB, XMLNAT64BIB{Name: bib.Name, IPv6: bib.IPv6, IPv6Port: bib.IPv6Port, IPv4: bib.IPv4, IPv4Port: bib.IPv4Port, Protocol: bib.Protocol})
		}
		x.NAT64 = xn
	}
	for _, name := range sortedMapKeysGeneric(c.NPTv6Bindings) {
		b := c.NPTv6Bindings[name]
		if b != nil {
			x.NPTv6Bindings.Binding = append(x.NPTv6Bindings.Binding, XMLNPTv6Binding{Name: name, Interface: b.Interface, Internal: b.Internal, External: b.External})
		}
	}
	for _, name := range sortedMapKeysGeneric(c.CGNATRules) {
		r := c.CGNATRules[name]
		if r != nil {
			x.CGNATRules.Rule = append(x.CGNATRules.Rule, XMLCGNATRule{Name: name, InsidePrefix: r.InsidePrefix, OutsideStart: r.OutsideStart, OutsideEnd: r.OutsideEnd, BlockSize: r.BlockSize, FromZone: r.FromZone, ToZone: r.ToZone})
		}
	}
	feedNames := make([]string, 0, len(c.ThreatFeeds))
	for name := range c.ThreatFeeds {
		feedNames = append(feedNames, name)
	}
	sort.Strings(feedNames)
	for _, name := range feedNames {
		feed := c.ThreatFeeds[name]
		x.ThreatFeeds.Feed = append(x.ThreatFeeds.Feed, XMLThreatFeed{Name: name, URL: feed.URL, Interval: feed.Interval})
	}
	policyTestNames := make([]string, 0, len(c.PolicyTests))
	for name := range c.PolicyTests {
		policyTestNames = append(policyTestNames, name)
	}
	sort.Strings(policyTestNames)
	for _, name := range policyTestNames {
		t := c.PolicyTests[name]
		x.PolicyTests.Test = append(x.PolicyTests.Test, XMLPolicyTest{Name: name, FromZone: t.FromZone, ToZone: t.ToZone, Protocol: t.Protocol, Source: t.Source, Destination: t.Destination, DestinationPort: t.DestinationPort, Expect: t.Expect, Description: t.Description, DynamicApplication: t.DynamicApplication})
	}
	if c.Services != nil {
		xs := &XMLServices{}
		for _, name := range sortedMapKeysGeneric(c.Services.DHCPServers) {
			srv := c.Services.DHCPServers[name]
			if srv != nil {
				xs.DHCPServers = append(xs.DHCPServers, XMLDHCPServer{Name: name, Interface: srv.Interface, PoolStart: srv.PoolStart, PoolEnd: srv.PoolEnd, Gateway: srv.Gateway, DNS: srv.DNS, Netmask: srv.Netmask, ServerID: srv.ServerID, LeaseTime: srv.LeaseTime})
			}
		}
		for _, name := range sortedMapKeysGeneric(c.Services.DHCPRelays) {
			r := c.Services.DHCPRelays[name]
			if r != nil {
				xs.DHCPRelays = append(xs.DHCPRelays, XMLDHCPRelay{Name: name, Interface: r.Interface, Server: r.Server, Address: r.Address, Option82: r.Option82})
			}
		}
		for _, name := range sortedMapKeysGeneric(c.Services.DHCPClients) {
			cl := c.Services.DHCPClients[name]
			if cl != nil {
				xs.DHCPClients = append(xs.DHCPClients, XMLDHCPClient{Name: name, Interface: cl.Interface, Hostname: cl.Hostname, RenewTime: cl.RenewTime})
			}
		}
		for _, name := range sortedMapKeysGeneric(c.Services.DHCPv6PDClients) {
			cl := c.Services.DHCPv6PDClients[name]
			if cl != nil {
				xs.DHCPv6PDClients = append(xs.DHCPv6PDClients, XMLDHCPv6PDClient{Name: name, Interface: cl.Interface, PrefixLength: cl.PrefixLength, RenewTime: cl.RenewTime})
			}
		}
		for _, iface := range sortedMapKeysGeneric(c.Services.RouterAdvertisements) {
			ra := c.Services.RouterAdvertisements[iface]
			if ra != nil {
				xs.RouterAdvertisements = append(xs.RouterAdvertisements, XMLRouterAdvertisement{Interface: iface, PDClient: ra.PDClient, PrefixLength: ra.PrefixLength, Lifetime: ra.Lifetime, ValidLifetime: ra.ValidLifetime, PreferredLifetime: ra.PreferredLifetime, Managed: ra.Managed, OtherConfig: ra.OtherConfig})
			}
		}
		x.Services = xs
	}
	if c.QoS != nil && !c.QoS.Empty() {
		xq := &XMLQoS{LineRate: c.QoS.LineRate, DefaultForwardingClass: c.QoS.DefaultForwardingClass}
		for _, name := range sortedMapKeysGeneric(c.QoS.ForwardingClasses) {
			fc := c.QoS.ForwardingClasses[name]
			if fc != nil {
				xq.ForwardingClasses = append(xq.ForwardingClasses, XMLQoSForwardingClass{Name: name, Queue: fc.Queue, Priority: fc.Priority, DSCP: fc.DSCP, Rate: fc.Rate, Burst: fc.Burst, PoliceRate: fc.PoliceRate, PoliceBurst: fc.PoliceBurst, QueueLimit: fc.QueueLimit})
			}
		}
		for _, name := range sortedMapKeysGeneric(c.QoS.Classifiers) {
			cl := c.QoS.Classifiers[name]
			if cl != nil {
				xq.Classifiers = append(xq.Classifiers, XMLQoSClassifier{Name: name, Protocol: cl.Protocol, DestinationPort: cl.DestinationPort, SourceAddress: cl.SourceAddress, DestinationAddress: cl.DestinationAddress, DSCP: cl.DSCP, ForwardingClass: cl.ForwardingClass})
			}
		}
		x.QoS = xq
	}
	if c.PKI != nil && !c.PKI.Empty() {
		xp := &XMLPKI{}
		for _, name := range sortedMapKeysGeneric(c.PKI.CAs) {
			ca := c.PKI.CAs[name]
			if ca != nil {
				xp.CAs = append(xp.CAs, XMLPKICA{Name: name, CertificateFile: ca.CertificateFile, CRLFile: ca.CRLFile, WarnDays: ca.WarnDays})
			}
		}
		for _, name := range sortedMapKeysGeneric(c.PKI.Certificates) {
			cert := c.PKI.Certificates[name]
			if cert != nil {
				xp.Certificates = append(xp.Certificates, XMLPKICertificate{Name: name, CertificateFile: cert.CertificateFile, PrivateKeyFile: cert.PrivateKeyFile, CA: cert.CA, CRLFile: cert.CRLFile, WarnDays: cert.WarnDays, Services: append([]string(nil), cert.Services...)})
			}
		}
		x.PKI = xp
	}
	if c.Routing != nil {
		r := c.Routing
		xr := &XMLRouting{FRR: XMLFRR{Enabled: r.FRR.Enabled, ConfigFile: r.FRR.ConfigFile, ReloadCommand: r.FRR.ReloadCommand, DisableRouteSync: r.FRR.DisableRouteSync}, RouterID: r.RouterID}
		if r.BGP != nil {
			xb := &XMLBGP{LocalAS: r.BGP.LocalAS, RouterID: r.BGP.RouterID}
			for _, name := range sortedMapKeysGeneric(r.BGP.Groups) {
				g := r.BGP.Groups[name]
				if g != nil {
					xb.Groups = append(xb.Groups, XMLBGPGroup{Name: name, Type: g.Type, Import: g.Import, Export: g.Export})
				}
			}
			for _, n := range r.BGP.Neighbors {
				xb.Neighbors = append(xb.Neighbors, XMLBGPNeighbor{Address: n.Address, Group: n.Group, RemoteAS: n.RemoteAS, Description: n.Description, Password: n.Password, UpdateSource: n.UpdateSource, BFD: n.BFD, RouteMapIn: n.RouteMapIn, RouteMapOut: n.RouteMapOut})
			}
			for _, n := range r.BGP.Networks {
				xb.Networks = append(xb.Networks, XMLBGPNetwork{Prefix: n.Prefix, RouteMap: n.RouteMap})
			}
			xr.BGP = xb
		}
		if r.OSPF != nil {
			xo := &XMLOSPF{RouterID: r.OSPF.RouterID}
			for _, oi := range r.OSPF.Interfaces {
				xo.Interfaces = append(xo.Interfaces, XMLOSPFInterface{Name: oi.Name, Area: oi.Area, Passive: oi.Passive, BFD: oi.BFD, Cost: oi.Cost, Priority: oi.Priority})
			}
			xr.OSPF = xo
		}
		if r.BFD != nil {
			xr.BFD = &XMLBFD{Enabled: r.BFD.Enabled, MinRX: r.BFD.MinRX, MinTX: r.BFD.MinTX, Multiplier: r.BFD.Multiplier}
		}
		xr.StaticRoutes = xmlStaticRoutes(r.StaticRoutes)
		for _, name := range sortedMapKeysGeneric(r.PrefixLists) {
			pl := r.PrefixLists[name]
			if pl != nil {
				xr.PrefixLists = append(xr.PrefixLists, XMLPrefixList{Name: name, Prefixes: append([]string(nil), pl.Prefixes...)})
			}
		}
		for _, name := range sortedMapKeysGeneric(r.PolicyStatements) {
			ps := r.PolicyStatements[name]
			if ps == nil {
				continue
			}
			xps := XMLPolicyStatement{Name: name}
			for _, term := range ps.Terms {
				xt := XMLPolicyTerm{Name: term.Name, From: XMLPolicyMatch{PrefixLists: append([]string(nil), term.From.PrefixLists...), Protocol: term.From.Protocol, Neighbor: term.From.Neighbor, ValidationState: term.From.ValidationState, ASPath: term.From.ASPath}, Then: XMLPolicyActions{LocalPreference: term.Then.LocalPreference, Community: term.Then.Community}}
				if term.Then.Accept != nil {
					if *term.Then.Accept {
						xt.Then.Action = "accept"
					} else {
						xt.Then.Action = "reject"
					}
				}
				xps.Terms = append(xps.Terms, xt)
			}
			xr.PolicyStatements = append(xr.PolicyStatements, xps)
		}
		for _, link := range r.WANLinks {
			xr.WANLinks = append(xr.WANLinks, XMLWANLink{Name: link.Name, Interface: link.Interface, Gateway: link.Gateway, Probe: link.Probe, Interval: link.Interval, Timeout: link.Timeout, FailureThreshold: link.FailureThreshold, SuccessThreshold: link.SuccessThreshold, Priority: link.Priority, Table: link.Table, Disabled: link.Disabled})
		}
		for _, rule := range r.PolicyBasedRoutes {
			xr.PolicyBasedRoutes = append(xr.PolicyBasedRoutes, XMLPolicyBasedRoute{Name: rule.Name, FromZone: rule.FromZone, SourceAddress: rule.SourceAddress, DestinationAddress: rule.DestinationAddress, Protocol: rule.Protocol, DestinationPort: rule.DestinationPort, WANLink: rule.WANLink, Disabled: rule.Disabled})
		}
		for _, name := range sortedMapKeysGeneric(r.RoutingInstances) {
			inst := r.RoutingInstances[name]
			if inst != nil {
				xr.RoutingInstances = append(xr.RoutingInstances, XMLRoutingInstance{Name: name, InstanceType: inst.InstanceType, RouteDistinguisher: inst.RouteDistinguisher, VRFTarget: inst.VRFTarget, VRFTargetImport: append([]string(nil), inst.VRFTargetImport...), VRFTargetExport: append([]string(nil), inst.VRFTargetExport...), VRFImport: append([]string(nil), inst.VRFImport...), VRFExport: append([]string(nil), inst.VRFExport...), Interfaces: append([]string(nil), inst.Interfaces...), Table: inst.Table, StaticRoutes: xmlStaticRoutes(inst.StaticRoutes)})
			}
		}
		x.Routing = xr
	}
	for _, p := range c.Policies {
		x.Policies.Policy = append(x.Policies.Policy, XMLPolicy{
			Name: p.Name, FromZone: p.FromZone, ToZone: p.ToZone,
			Protocol: p.Protocol, DestinationPort: p.DestinationPort, Application: p.Application,
			SourceAddress: p.SourceAddress, SourceAddressBook: p.SourceAddressBook,
			DestinationAddress: p.DestinationAddress, DestinationAddressBook: p.DestinationAddressBook,
			SourceAddressRefs:      append([]string(nil), p.SourceAddressRefs...),
			DestinationAddressRefs: append([]string(nil), p.DestinationAddressRefs...),
			DynamicApplications:    append([]string(nil), p.DynamicApplications...),
			Description:            p.Description, SchedulerName: p.SchedulerName,
			LogSessionInit: p.LogSessionInit, LogSessionClose: p.LogSessionClose,
			Action: p.Action, Inspect: p.Inspect, Inactive: p.Inactive,
		})
	}
	return x
}

func configPolicyFromXML(p XMLPolicy) config.Policy {
	return config.Policy{
		Name: p.Name, FromZone: p.FromZone, ToZone: p.ToZone,
		Protocol: p.Protocol, DestinationPort: p.DestinationPort, Application: p.Application,
		SourceAddress: p.SourceAddress, SourceAddressBook: p.SourceAddressBook,
		DestinationAddress: p.DestinationAddress, DestinationAddressBook: p.DestinationAddressBook,
		SourceAddressRefs:      append([]string(nil), p.SourceAddressRefs...),
		DestinationAddressRefs: append([]string(nil), p.DestinationAddressRefs...),
		DynamicApplications:    append([]string(nil), p.DynamicApplications...),
		Description:            p.Description, SchedulerName: p.SchedulerName,
		LogSessionInit: p.LogSessionInit, LogSessionClose: p.LogSessionClose,
		Action: p.Action, Inspect: p.Inspect, Inactive: p.Inactive,
	}
}

// ConfigFromXML converts a NETCONF XML configuration into a Config.
func ConfigFromXML(x XMLConfig) config.Config {
	c := config.NewDefault()
	c.Hostname = x.Hostname
	c.Zones = append([]string(nil), x.Zones.Zone...)
	for _, i := range x.Interfaces.Interface {
		c.Interfaces[i.Name] = i.Zone
	}
	for _, b := range x.AddressBooks.Book {
		c.AddressBooks[b.Name] = append([]string(nil), b.Addresses...)
	}
	for _, a := range x.NamedAddresses.Address {
		c.NamedAddresses[a.Name] = config.NamedAddress{
			Addresses: append([]string(nil), a.Addresses...),
			DNSNames:  append([]string(nil), a.DNSNames...),
		}
	}
	for _, a := range x.AddressSets.Set {
		c.AddressSets[a.Name] = config.AddressSet{Members: append([]string(nil), a.Members...)}
	}
	for _, s := range x.Schedules.Schedule {
		c.Schedules[s.Name] = config.Schedule{StartTime: s.StartTime, EndTime: s.EndTime, Days: append([]string(nil), s.Days...)}
	}
	for _, v := range x.VLANs.VLAN {
		c.VLANs[v.Name] = config.VLANSpec{Parent: v.Parent, ID: v.ID, Unit: v.Unit, Junos: v.Junos}
	}
	for _, xc := range x.InterfaceConfigs.Interface {
		ic := &config.InterfaceConfig{
			Description: xc.Description, HostInterface: xc.HostInterface,
			MTU: xc.MTU, Aggregate: xc.Aggregate,
		}
		if xc.Tunnel != nil {
			ic.Tunnel = &config.TunnelSpec{Source: xc.Tunnel.Source, Destination: xc.Tunnel.Destination, Protocol: xc.Tunnel.Protocol}
		}
		if len(xc.Units) > 0 {
			ic.Units = map[int]*config.InterfaceUnit{}
			for _, xu := range xc.Units {
				u := &config.InterfaceUnit{VLANID: xu.VLANID, Zone: xu.Zone, VRF: xu.VRF}
				if len(xu.IPv4) > 0 || len(xu.IPv6) > 0 {
					u.Families = map[string][]string{}
					if len(xu.IPv4) > 0 {
						u.Families["inet"] = append([]string(nil), xu.IPv4...)
					}
					if len(xu.IPv6) > 0 {
						u.Families["inet6"] = append([]string(nil), xu.IPv6...)
					}
				}
				ic.Units[xu.Number] = u
			}
		}
		c.InterfaceConfigs[xc.Name] = ic
	}
	for _, bd := range x.BridgeDomains.BridgeDomain {
		c.BridgeDomains[bd.Name] = &config.BridgeDomain{Name: bd.Name, DomainID: bd.DomainID, Members: append([]string(nil), bd.Members...)}
	}
	for _, b := range x.Bonds.Bond {
		c.Bonds[b.Name] = config.BondSpec{Mode: b.Mode, Members: append([]string(nil), b.Members...), Junos: b.Junos}
	}
	for _, v := range x.VRFs.VRF {
		c.VRFs[v.Name] = config.VRFSpec{Table: v.Table}
	}
	for _, a := range x.InterfaceVRFs.Assignment {
		c.InterfaceVRFs[a.Interface] = a.VRF
	}
	for _, p := range x.ZoneProtections.Protection {
		c.ZoneProtections[p.Zone] = config.ZoneProtection{
			MaxSessions: p.MaxSessions, SessionRate: p.SessionRate, SessionBurst: p.SessionBurst,
			PacketRate: p.PacketRate, PacketBurst: p.PacketBurst, AntiSpoof: p.AntiSpoof,
			AllowedSources: append([]string(nil), p.AllowedSources...),
		}
	}
	if x.Telemetry != nil {
		t := &config.TelemetryConfig{}
		if p := x.Telemetry.IPFIX; p != nil {
			t.IPFIX = &config.IPFIXConfig{Collector: p.Collector, Port: p.Port, Protocol: p.Protocol, SourceID: p.SourceID, Interval: p.Interval}
		}
		if s := x.Telemetry.Syslog; s != nil {
			t.Syslog = &config.SyslogConfig{Host: s.Host, Port: s.Port, Protocol: s.Protocol, Facility: s.Facility}
		}
		c.Telemetry = t
	}
	if x.RBAC != nil {
		c.RBAC = &config.RBACConfig{Enabled: x.RBAC.Enabled, DefaultRole: x.RBAC.DefaultRole, Users: map[string]string{}}
		for _, u := range x.RBAC.Users {
			c.RBAC.Users[u.Name] = u.Role
		}
	}
	if x.Auth != nil {
		xa := &config.AuthConfig{}
		mappingMap := func(list []XMLAuthMapping) map[string]string {
			if len(list) == 0 {
				return nil
			}
			m := map[string]string{}
			for _, item := range list {
				m[item.Name] = item.Role
			}
			return m
		}
		serverSlice := func(list []XMLAuthServer) []config.AuthServer {
			out := make([]config.AuthServer, 0, len(list))
			for _, s := range list {
				out = append(out, config.AuthServer{Host: s.Host, Port: s.Port, Secret: s.Secret, Timeout: s.Timeout})
			}
			return out
		}
		if x.Auth.RADIUS != nil {
			xa.RADIUS = &config.RadiusAuth{Servers: serverSlice(x.Auth.RADIUS.Servers), UserRoles: mappingMap(x.Auth.RADIUS.UserRoles), GroupRoles: mappingMap(x.Auth.RADIUS.GroupRoles)}
		}
		if x.Auth.TACACS != nil {
			xa.TACACS = &config.TacacsAuth{Servers: serverSlice(x.Auth.TACACS.Servers), UserRoles: mappingMap(x.Auth.TACACS.UserRoles), GroupRoles: mappingMap(x.Auth.TACACS.GroupRoles)}
		}
		if x.Auth.OIDC != nil {
			xa.OIDC = &config.OIDCAuth{Providers: map[string]*config.OIDCProvider{}}
			for _, p := range x.Auth.OIDC.Providers {
				xa.OIDC.Providers[p.Name] = &config.OIDCProvider{Issuer: p.Issuer, ClientID: p.ClientID, ClientSecret: p.ClientSecret, JWKSURL: p.JWKSURL, UsernameClaim: p.UsernameClaim, GroupsClaim: p.GroupsClaim, UserRoles: mappingMap(p.UserRoles), GroupRoles: mappingMap(p.GroupRoles)}
			}
		}
		if x.Auth.MTLS != nil {
			xa.MTLS = &config.MTLSAuth{CAFile: x.Auth.MTLS.CAFile, CRLFile: x.Auth.MTLS.CRLFile, UserRoles: mappingMap(x.Auth.MTLS.UserRoles), GroupRoles: mappingMap(x.Auth.MTLS.GroupRoles)}
		}
		if len(x.Auth.APITokens) > 0 {
			xa.APITokens = map[string]*config.APIToken{}
			for _, t := range x.Auth.APITokens {
				xa.APITokens[t.Name] = &config.APIToken{Token: t.Token, Role: t.Role, Scopes: append([]string(nil), t.Scopes...), ExpiresAt: t.ExpiresAt, Revoked: t.Revoked}
			}
		}
		c.Auth = xa
	}
	if x.SNMP != nil {
		c.SNMP = &config.SNMPConfig{Enabled: x.SNMP.Enabled, Listen: x.SNMP.Listen, EngineID: x.SNMP.EngineID, Users: map[string]*config.SNMPUser{}}
		for _, u := range x.SNMP.Users {
			c.SNMP.Users[u.Name] = &config.SNMPUser{AuthProtocol: u.AuthProtocol, AuthPassword: u.AuthPassword, PrivProtocol: u.PrivProtocol, PrivPassword: u.PrivPassword, SecurityLevel: u.SecurityLevel}
		}
	}
	for _, a := range x.Applications.Application {
		c.Applications[a.Name] = config.Application{Protocol: a.Protocol, DestinationPort: a.DestinationPort}
	}
	for _, s := range x.AppSets.Set {
		c.ApplicationSets[s.Name] = config.ApplicationSet{Members: append([]string(nil), s.Members...)}
	}
	for _, p := range x.NATPools.Pool {
		c.NATPools[p.Name] = config.NATPool{Addresses: append([]string(nil), p.Addresses...), PortRangeStart: p.PortRangeStart, PortRangeEnd: p.PortRangeEnd}
	}
	for _, rs := range x.NATRuleSets.RuleSet {
		c.NATRuleSets[rs.Kind+"/"+rs.Name] = &config.NATRuleSet{Name: rs.Name, Kind: rs.Kind, FromZone: rs.FromZone, ToZone: rs.ToZone}
	}
	for _, n := range x.NATRules.Rule {
		c.NATRules = append(c.NATRules, config.NATRule{
			Name: n.Name, RuleSet: n.RuleSet, Kind: n.Kind, FromZone: n.FromZone, ToZone: n.ToZone,
			Protocol: n.Protocol, DestinationPort: n.DestinationPort, Application: n.Application,
			SourceAddress: n.SourceAddress, SourceAddressBook: n.SourceAddressBook,
			DestinationAddress: n.DestinationAddress, DestinationAddressBook: n.DestinationAddressBook,
			TranslateSource: n.TranslateSource, TranslateSourcePool: n.TranslateSourcePool, TranslateDestination: n.TranslateDestination,
			TranslateSourceInterface: n.TranslateSourceInterface,
			TranslateDestinationPool: n.TranslateDestinationPool,
			TranslatePort:            n.TranslatePort, PortRangeStart: n.PortRangeStart, PortRangeEnd: n.PortRangeEnd,
			InternalZone: n.InternalZone, ExternalZone: n.ExternalZone,
			InternalAddress: n.InternalAddress, ExternalAddress: n.ExternalAddress,
		})
	}
	for _, sp := range x.ScreenProfiles.Profile {
		c.ScreenProfiles[sp.Name] = &config.ScreenProfile{
			TCPSynFlood: sp.TCPSynFlood, TCPSynFloodAttack: sp.TCPSynFloodAttack,
			TCPSynFloodSource: sp.TCPSynFloodSource, TCPSynFloodDestination: sp.TCPSynFloodDestination,
			TCPSynFloodTimeout: sp.TCPSynFloodTimeout,
			TCPLand:            sp.TCPLand, TCPWinNuke: sp.TCPWinNuke, TCPSync: sp.TCPSync,
			ICMPPingOfDeath: sp.ICMPPingOfDeath, ICMPIPSweep: sp.ICMPIPSweep,
			ICMPIPSweepThreshold: sp.ICMPIPSweepThreshold, ICMPFragment: sp.ICMPFragment,
			ICMPLarge: sp.ICMPLarge, UDPFlood: sp.UDPFlood, UDPFloodThreshold: sp.UDPFloodThreshold,
			IPSourceRouteOption: sp.IPSourceRouteOption, IPTearDrop: sp.IPTearDrop,
			IPUnknownProtocol: sp.IPUnknownProtocol, IPSpoofing: sp.IPSpoofing,
		}
	}
	for _, zs := range x.ZoneScreens.Screen {
		c.ZoneScreens[zs.Zone] = zs.Profile
	}
	for _, zh := range x.ZoneHostInbound.Zone {
		c.ZoneHostInbound[zh.Zone] = config.HostInboundTraffic{
			SystemServices: append([]string(nil), zh.SystemServices...),
			Protocols:      append([]string(nil), zh.Protocols...),
		}
	}
	if x.IPsecLocalKey != "" {
		c.IPsecLocalKey = x.IPsecLocalKey
	} else if x.IPsecProfiles.LocalKey != "" {
		c.IPsecLocalKey = x.IPsecProfiles.LocalKey
	}
	for _, p := range x.IPsecProfiles.Profile {
		prof := config.IPsecProfile{
			Name: p.Name, Zone: p.Zone, Interface: p.Interface,
			LocalAddress: p.LocalAddress, RemoteAddress: p.RemoteAddress,
			LocalID: p.LocalID, RemoteID: p.RemoteID,
			LocalTrafficSelector: p.LocalTrafficSelector, RemoteTrafficSelector: p.RemoteTrafficSelector,
			PreSharedKey: p.PreSharedKey, AuthMethod: p.AuthMethod, CertificateFile: p.CertificateFile,
			DisableNATTraversal: p.DisableNATTraversal, UDPEncapsulation: p.UDPEncapsulation,
			Protocol:       p.Protocol,
			PortRangeStart: p.PortRangeStart, PortRangeEnd: p.PortRangeEnd, Initiator: p.Initiator,
		}
		for _, sel := range p.TrafficSelectors {
			prof.TrafficSelectors = append(prof.TrafficSelectors, config.IPsecTrafficSelector{Local: sel.Local, Remote: sel.Remote})
		}
		c.IPsecProfiles = append(c.IPsecProfiles, prof)
	}
	for _, p := range x.IKEProposals.Proposal {
		c.IKEProposals[p.Name] = &config.IKEProposal{EncryptionAlgorithm: p.EncryptionAlgorithm, HashAlgorithm: p.HashAlgorithm, DHGroup: p.DHGroup, LifetimeSeconds: p.LifetimeSeconds}
	}
	for _, p := range x.IKEPolicies.Policy {
		c.IKEPolicies[p.Name] = &config.IKEPolicy{Proposals: append([]string(nil), p.Proposals...), PreSharedKey: p.PreSharedKey, AuthMethod: p.AuthMethod, CertificateFile: p.CertificateFile}
	}
	for _, g := range x.IKEGateways.Gateway {
		c.IKEGateways[g.Name] = &config.IKEGateway{Policy: g.Policy, LocalAddress: g.LocalAddress, RemoteAddress: g.RemoteAddress, LocalInterface: g.LocalInterface, LocalID: g.LocalID, RemoteID: g.RemoteID, DisableNATTraversal: g.DisableNATTraversal, UDPEncapsulation: g.UDPEncapsulation, Initiator: g.Initiator}
	}
	for _, p := range x.IPsecProposals.Proposal {
		c.IPsecProposals[p.Name] = &config.IPsecProposal{Protocol: p.Protocol, EncryptionAlgorithm: p.EncryptionAlgorithm, AuthenticationAlgorithm: p.AuthenticationAlgorithm, LifetimeSeconds: p.LifetimeSeconds}
	}
	for _, p := range x.IPsecPolicies.Policy {
		c.IPsecPolicies[p.Name] = &config.IPsecPolicy{Proposals: append([]string(nil), p.Proposals...), PerfectForwardSecrecy: p.PerfectForwardSecrecy}
	}
	for _, v := range x.IPsecVPNs.VPN {
		vpn := &config.IPsecVPN{Name: v.Name, BindInterface: v.BindInterface, Gateway: v.Gateway, IPsecPolicy: v.IPsecPolicy, Zone: v.Zone, Protocol: v.Protocol, PortRangeStart: v.PortRangeStart, PortRangeEnd: v.PortRangeEnd, Initiator: v.Initiator}
		for _, sel := range v.TrafficSelectors {
			vpn.TrafficSelectors = append(vpn.TrafficSelectors, config.IPsecTrafficSelector{Local: sel.Local, Remote: sel.Remote})
		}
		c.IPsecVPNs[v.Name] = vpn
	}
	for _, ra := range x.IKERemoteAccesses.RemoteAccess {
		c.IKERemoteAccesses[ra.Name] = &config.IKERemoteAccess{Name: ra.Name, Gateway: ra.Gateway, IPsecPolicy: ra.IPsecPolicy, RemoteAddress: ra.RemoteAddress, ClientID: ra.ClientID, ClientAddress: ra.ClientAddress, LocalSubnet: ra.LocalSubnet, Zone: ra.Zone, PreSharedKey: ra.PreSharedKey, Revoked: ra.Revoked, Disabled: ra.Disabled}
	}
	for _, wg := range x.WireGuardInterfaces.Interface {
		out := &config.WireGuardInterface{Name: wg.Name, ListenPort: wg.ListenPort, PrivateKey: wg.PrivateKey, SourceAddress: wg.SourceAddress, Address: wg.Address, Zone: wg.Zone, MTU: wg.MTU, Disabled: wg.Disabled, Peers: map[string]*config.WireGuardPeer{}}
		for _, peer := range wg.Peers {
			out.Peers[peer.Name] = &config.WireGuardPeer{Name: peer.Name, PublicKey: peer.PublicKey, Endpoint: peer.Endpoint, EndpointPort: peer.EndpointPort, AllowedIPs: append([]string(nil), peer.AllowedIPs...), PreSharedKey: peer.PreSharedKey, Keepalive: peer.Keepalive, Revoked: peer.Revoked, Disabled: peer.Disabled}
		}
		c.WireGuardInterfaces[wg.Name] = out
	}
	if x.NAT64 != nil {
		n := &config.NAT64Config{Prefix: x.NAT64.Prefix, InsideInterface: x.NAT64.InsideInterface, OutsideInterface: x.NAT64.OutsideInterface, DNS64: x.NAT64.DNS64}
		for _, pool := range x.NAT64.Pools {
			n.Pools = append(n.Pools, config.NAT64Pool{Start: pool.Start, End: pool.End})
		}
		for _, bib := range x.NAT64.StaticBIB {
			n.StaticBIB = append(n.StaticBIB, config.NAT64StaticBIB{Name: bib.Name, IPv6: bib.IPv6, IPv6Port: bib.IPv6Port, IPv4: bib.IPv4, IPv4Port: bib.IPv4Port, Protocol: bib.Protocol})
		}
		c.NAT64 = n
	}
	for _, b := range x.NPTv6Bindings.Binding {
		c.NPTv6Bindings[b.Name] = &config.NPTv6Binding{Name: b.Name, Interface: b.Interface, Internal: b.Internal, External: b.External}
	}
	for _, r := range x.CGNATRules.Rule {
		c.CGNATRules[r.Name] = &config.CGNATRule{Name: r.Name, InsidePrefix: r.InsidePrefix, OutsideStart: r.OutsideStart, OutsideEnd: r.OutsideEnd, BlockSize: r.BlockSize, FromZone: r.FromZone, ToZone: r.ToZone}
	}
	for _, p := range x.Policies.Policy {
		c.Policies = append(c.Policies, configPolicyFromXML(p))
	}
	ds := config.DefaultSuricata()
	c.Suricata = config.SuricataConfig{
		Enabled: x.Suricata.Enabled, EveLog: x.Suricata.EveLog,
		BlockAlerts: x.Suricata.BlockAlerts, BlockTimeout: x.Suricata.BlockTimeout,
		Mode: x.Suricata.Mode, FailurePolicy: x.Suricata.FailurePolicy,
		InspectionTimeout: x.Suricata.InspectionTimeout,
		VerdictSocket:     x.Suricata.VerdictSocket,
		VerdictCommand:    x.Suricata.VerdictCommand,
	}
	if c.Suricata.InspectionTimeout == 0 {
		c.Suricata.InspectionTimeout = ds.InspectionTimeout
	}
	if c.Suricata.VerdictSocket == "" {
		c.Suricata.VerdictSocket = ds.VerdictSocket
	}
	if len(x.ThreatFeeds.Feed) > 0 {
		c.ThreatFeeds = map[string]config.ThreatFeed{}
		for _, feed := range x.ThreatFeeds.Feed {
			c.ThreatFeeds[feed.Name] = config.ThreatFeed{URL: feed.URL, Interval: feed.Interval}
		}
	}
	if x.QoS != nil {
		q := &config.QoSConfig{LineRate: x.QoS.LineRate, DefaultForwardingClass: x.QoS.DefaultForwardingClass}
		if len(x.QoS.ForwardingClasses) > 0 {
			q.ForwardingClasses = map[string]*config.ForwardingClass{}
			for _, fc := range x.QoS.ForwardingClasses {
				q.ForwardingClasses[fc.Name] = &config.ForwardingClass{Queue: fc.Queue, Priority: fc.Priority, DSCP: fc.DSCP, Rate: fc.Rate, Burst: fc.Burst, PoliceRate: fc.PoliceRate, PoliceBurst: fc.PoliceBurst, QueueLimit: fc.QueueLimit}
			}
		}
		if len(x.QoS.Classifiers) > 0 {
			q.Classifiers = map[string]*config.QoSClassifier{}
			for _, cl := range x.QoS.Classifiers {
				q.Classifiers[cl.Name] = &config.QoSClassifier{Protocol: cl.Protocol, DestinationPort: cl.DestinationPort, SourceAddress: cl.SourceAddress, DestinationAddress: cl.DestinationAddress, DSCP: cl.DSCP, ForwardingClass: cl.ForwardingClass}
			}
		}
		c.QoS = q
	}
	if x.PKI != nil {
		pk := &config.PKIConfig{}
		if len(x.PKI.CAs) > 0 {
			pk.CAs = map[string]*config.PKICA{}
			for _, ca := range x.PKI.CAs {
				pk.CAs[ca.Name] = &config.PKICA{CertificateFile: ca.CertificateFile, CRLFile: ca.CRLFile, WarnDays: ca.WarnDays}
			}
		}
		if len(x.PKI.Certificates) > 0 {
			pk.Certificates = map[string]*config.PKICertificate{}
			for _, cert := range x.PKI.Certificates {
				pk.Certificates[cert.Name] = &config.PKICertificate{CertificateFile: cert.CertificateFile, PrivateKeyFile: cert.PrivateKeyFile, CA: cert.CA, CRLFile: cert.CRLFile, WarnDays: cert.WarnDays, Services: append([]string(nil), cert.Services...)}
			}
		}
		c.PKI = pk
	}
	if len(x.PolicyTests.Test) > 0 {
		c.PolicyTests = map[string]config.PolicyTest{}
		for _, t := range x.PolicyTests.Test {
			c.PolicyTests[t.Name] = config.PolicyTest{FromZone: t.FromZone, ToZone: t.ToZone, Protocol: t.Protocol, Source: t.Source, Destination: t.Destination, DestinationPort: t.DestinationPort, Expect: t.Expect, Description: t.Description, DynamicApplication: t.DynamicApplication}
		}
	}
	if x.Services != nil {
		svc := &config.ServicesConfig{}
		if len(x.Services.DHCPServers) > 0 {
			svc.DHCPServers = map[string]*config.DHCPServerConfig{}
			for _, s := range x.Services.DHCPServers {
				svc.DHCPServers[s.Name] = &config.DHCPServerConfig{Interface: s.Interface, PoolStart: s.PoolStart, PoolEnd: s.PoolEnd, Gateway: s.Gateway, DNS: s.DNS, Netmask: s.Netmask, ServerID: s.ServerID, LeaseTime: s.LeaseTime}
			}
		}
		if len(x.Services.DHCPRelays) > 0 {
			svc.DHCPRelays = map[string]*config.DHCPRelayConfig{}
			for _, r := range x.Services.DHCPRelays {
				svc.DHCPRelays[r.Name] = &config.DHCPRelayConfig{Interface: r.Interface, Server: r.Server, Address: r.Address, Option82: r.Option82}
			}
		}
		if len(x.Services.DHCPClients) > 0 {
			svc.DHCPClients = map[string]*config.DHCPClientConfig{}
			for _, cl := range x.Services.DHCPClients {
				svc.DHCPClients[cl.Name] = &config.DHCPClientConfig{Interface: cl.Interface, Hostname: cl.Hostname, RenewTime: cl.RenewTime}
			}
		}
		if len(x.Services.DHCPv6PDClients) > 0 {
			svc.DHCPv6PDClients = map[string]*config.DHCPv6PDClientConfig{}
			for _, cl := range x.Services.DHCPv6PDClients {
				svc.DHCPv6PDClients[cl.Name] = &config.DHCPv6PDClientConfig{Interface: cl.Interface, PrefixLength: cl.PrefixLength, RenewTime: cl.RenewTime}
			}
		}
		if len(x.Services.RouterAdvertisements) > 0 {
			svc.RouterAdvertisements = map[string]*config.RouterAdvertisementConfig{}
			for _, ra := range x.Services.RouterAdvertisements {
				svc.RouterAdvertisements[ra.Interface] = &config.RouterAdvertisementConfig{PDClient: ra.PDClient, PrefixLength: ra.PrefixLength, Lifetime: ra.Lifetime, ValidLifetime: ra.ValidLifetime, PreferredLifetime: ra.PreferredLifetime, Managed: ra.Managed, OtherConfig: ra.OtherConfig}
			}
		}
		c.Services = svc
	}
	if x.Routing != nil {
		r := &config.RoutingConfig{FRR: config.FRRConfig{Enabled: x.Routing.FRR.Enabled, ConfigFile: x.Routing.FRR.ConfigFile, ReloadCommand: x.Routing.FRR.ReloadCommand, DisableRouteSync: x.Routing.FRR.DisableRouteSync}, RouterID: x.Routing.RouterID}
		if x.Routing.BGP != nil {
			b := &config.BGPConfig{LocalAS: x.Routing.BGP.LocalAS, RouterID: x.Routing.BGP.RouterID}
			if len(x.Routing.BGP.Groups) > 0 {
				b.Groups = map[string]*config.BGPGroup{}
				for _, g := range x.Routing.BGP.Groups {
					b.Groups[g.Name] = &config.BGPGroup{Name: g.Name, Type: g.Type, Import: g.Import, Export: g.Export}
				}
			}
			for _, n := range x.Routing.BGP.Neighbors {
				b.Neighbors = append(b.Neighbors, config.BGPNeighbor{Address: n.Address, Group: n.Group, RemoteAS: n.RemoteAS, Description: n.Description, Password: n.Password, UpdateSource: n.UpdateSource, BFD: n.BFD, RouteMapIn: n.RouteMapIn, RouteMapOut: n.RouteMapOut})
			}
			for _, n := range x.Routing.BGP.Networks {
				b.Networks = append(b.Networks, config.BGPNetwork{Prefix: n.Prefix, RouteMap: n.RouteMap})
			}
			r.BGP = b
		}
		if x.Routing.OSPF != nil {
			o := &config.OSPFConfig{RouterID: x.Routing.OSPF.RouterID}
			for _, oi := range x.Routing.OSPF.Interfaces {
				o.Interfaces = append(o.Interfaces, config.OSPFInterface{Name: oi.Name, Area: oi.Area, Passive: oi.Passive, BFD: oi.BFD, Cost: oi.Cost, Priority: oi.Priority})
			}
			r.OSPF = o
		}
		if x.Routing.BFD != nil {
			r.BFD = &config.BFDConfig{Enabled: x.Routing.BFD.Enabled, MinRX: x.Routing.BFD.MinRX, MinTX: x.Routing.BFD.MinTX, Multiplier: x.Routing.BFD.Multiplier}
		}
		r.StaticRoutes = configStaticRoutes(x.Routing.StaticRoutes)
		if len(x.Routing.PrefixLists) > 0 {
			r.PrefixLists = map[string]*config.PrefixList{}
			for _, pl := range x.Routing.PrefixLists {
				r.PrefixLists[pl.Name] = &config.PrefixList{Prefixes: append([]string(nil), pl.Prefixes...)}
			}
		}
		if len(x.Routing.PolicyStatements) > 0 {
			r.PolicyStatements = map[string]*config.PolicyStatement{}
			for _, ps := range x.Routing.PolicyStatements {
				out := &config.PolicyStatement{}
				for _, term := range ps.Terms {
					pt := config.PolicyTerm{Name: term.Name, From: config.PolicyMatch{PrefixLists: append([]string(nil), term.From.PrefixLists...), Protocol: term.From.Protocol, Neighbor: term.From.Neighbor, ValidationState: term.From.ValidationState, ASPath: term.From.ASPath}, Then: config.PolicyActions{LocalPreference: term.Then.LocalPreference, Community: term.Then.Community}}
					if term.Then.Action == "accept" {
						v := true
						pt.Then.Accept = &v
					} else if term.Then.Action == "reject" {
						v := false
						pt.Then.Accept = &v
					}
					out.Terms = append(out.Terms, pt)
				}
				r.PolicyStatements[ps.Name] = out
			}
		}
		for _, link := range x.Routing.WANLinks {
			r.WANLinks = append(r.WANLinks, config.WANLink{Name: link.Name, Interface: link.Interface, Gateway: link.Gateway, Probe: link.Probe, Interval: link.Interval, Timeout: link.Timeout, FailureThreshold: link.FailureThreshold, SuccessThreshold: link.SuccessThreshold, Priority: link.Priority, Table: link.Table, Disabled: link.Disabled})
		}
		for _, rule := range x.Routing.PolicyBasedRoutes {
			r.PolicyBasedRoutes = append(r.PolicyBasedRoutes, config.PolicyBasedRoute{Name: rule.Name, FromZone: rule.FromZone, SourceAddress: rule.SourceAddress, DestinationAddress: rule.DestinationAddress, Protocol: rule.Protocol, DestinationPort: rule.DestinationPort, WANLink: rule.WANLink, Disabled: rule.Disabled})
		}
		if len(x.Routing.RoutingInstances) > 0 {
			r.RoutingInstances = map[string]*config.RoutingInstance{}
			for _, inst := range x.Routing.RoutingInstances {
				r.RoutingInstances[inst.Name] = &config.RoutingInstance{Name: inst.Name, InstanceType: inst.InstanceType, RouteDistinguisher: inst.RouteDistinguisher, VRFTarget: inst.VRFTarget, VRFTargetImport: append([]string(nil), inst.VRFTargetImport...), VRFTargetExport: append([]string(nil), inst.VRFTargetExport...), VRFImport: append([]string(nil), inst.VRFImport...), VRFExport: append([]string(nil), inst.VRFExport...), Interfaces: append([]string(nil), inst.Interfaces...), Table: inst.Table, StaticRoutes: configStaticRoutes(inst.StaticRoutes)}
			}
		}
		c.Routing = r
	}
	if x.Management != nil && len(x.Management.AllowedSources) > 0 {
		c.Management = &config.ManagementConfig{AllowedSources: append([]string(nil), x.Management.AllowedSources...)}
	}
	c.Flow = config.Flow{
		SessionLimit:   x.Flow.SessionLimit,
		TCPEstablished: x.Flow.TCPEstablished,
		TCPUnreplied:   x.Flow.TCPUnreplied,
		UDPTimeout:     x.Flow.UDPTimeout,
		ICMPTimeout:    x.Flow.ICMPTimeout,
	}
	if x.LogicalSystems != nil && len(x.LogicalSystems.Systems) > 0 {
		c.LogicalSystems = map[string]*config.LogicalSystem{}
		for _, s := range x.LogicalSystems.Systems {
			c.LogicalSystems[s.Name] = &config.LogicalSystem{}
		}
	}
	if x.SecurityProfiles != nil && len(x.SecurityProfiles.Profiles) > 0 {
		c.SecurityProfiles = map[string]*config.SecurityProfile{}
		for _, xp := range x.SecurityProfiles.Profiles {
			p := &config.SecurityProfile{Root: xp.Root, LogicalSystems: append([]string(nil), xp.LogicalSystems...)}
			for _, l := range xp.Limits {
				if p.Limits == nil {
					p.Limits = map[string]config.ResourceLimit{}
				}
				p.Limits[l.Resource] = config.ResourceLimit{Maximum: l.Maximum, Reserved: l.Reserved}
			}
			c.SecurityProfiles[xp.Name] = p
		}
	}
	if x.Login != nil {
		c.Login = &config.LoginConfig{}
		for _, class := range x.Login.Classes {
			if c.Login.Classes == nil {
				c.Login.Classes = map[string]*config.LoginClass{}
			}
			c.Login.Classes[class.Name] = &config.LoginClass{LogicalSystem: class.LogicalSystem}
		}
		for _, user := range x.Login.Users {
			if c.Login.Users == nil {
				c.Login.Users = map[string]string{}
			}
			c.Login.Users[user.Name] = user.Class
		}
	}
	c.EnsureDefaults()
	c.Normalize()
	return c
}

func sortedMapKeysGeneric[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
