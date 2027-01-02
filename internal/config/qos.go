package config

import (
	"fmt"
	"net"
	"strings"
)

const (
	DefaultQoSLineRate   = 1000000 // kbps (1 Gbps)
	DefaultQoSQueueLimit = 65536   // bytes
	DefaultQoSPriority   = 0
	DefaultQoSBurst      = 1500 // bytes
)

// QoSConfig configures class-of-service classification, DSCP marking and
// the two rate limits of a class. Both limits drop; nothing is queued.
type QoSConfig struct {
	LineRate               int                         `json:"line_rate,omitempty"`
	DefaultForwardingClass string                      `json:"default_forwarding_class,omitempty"`
	ForwardingClasses      map[string]*ForwardingClass `json:"forwarding_classes,omitempty"`
	Classifiers            map[string]*QoSClassifier   `json:"classifiers,omitempty"`
}

// ForwardingClass defines a traffic class with optional DSCP marking, shaper
// and policer parameters. Rates are in kbps, bursts and limits in bytes.
type ForwardingClass struct {
	Queue       int  `json:"queue,omitempty"`
	Priority    int  `json:"priority,omitempty"`
	DSCP        *int `json:"dscp,omitempty"`
	Rate        int  `json:"rate,omitempty"`
	Burst       int  `json:"burst,omitempty"`
	PoliceRate  int  `json:"police_rate,omitempty"`
	PoliceBurst int  `json:"police_burst,omitempty"`
	QueueLimit  int  `json:"queue_limit,omitempty"`
}

// QoSClassifier matches packets and assigns a forwarding class.
type QoSClassifier struct {
	Protocol           string `json:"protocol,omitempty"`
	DestinationPort    int    `json:"destination_port,omitempty"`
	SourceAddress      string `json:"source_address,omitempty"`
	DestinationAddress string `json:"destination_address,omitempty"`
	DSCP               *int   `json:"dscp,omitempty"`
	ForwardingClass    string `json:"forwarding_class"`
}

var qosProtocols = []string{"any", "tcp", "udp", "icmp", "icmpv6"}

func intPtr(v int) *int { return &v }

func (c *Config) ensureQoS() *QoSConfig {
	if c.QoS == nil {
		c.QoS = &QoSConfig{LineRate: DefaultQoSLineRate}
	}
	if c.QoS.LineRate == 0 {
		c.QoS.LineRate = DefaultQoSLineRate
	}
	if c.QoS.ForwardingClasses == nil {
		c.QoS.ForwardingClasses = map[string]*ForwardingClass{}
	}
	if c.QoS.Classifiers == nil {
		c.QoS.Classifiers = map[string]*QoSClassifier{}
	}
	return c.QoS
}

func (q *QoSConfig) Empty() bool {
	return q == nil || (len(q.ForwardingClasses) == 0 && len(q.Classifiers) == 0 && q.DefaultForwardingClass == "" && (q.LineRate == 0 || q.LineRate == DefaultQoSLineRate))
}

func (c *Config) setClassOfService(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set class-of-service line-rate <kbps> | default-forwarding-class <name> | forwarding-class <name> ... | classifier <name> ...")
	}
	kw, err := resolveKeyword(args[0], "line-rate", "default-forwarding-class", "forwarding-class", "classifier")
	if err != nil {
		return err
	}
	q := c.ensureQoS()
	switch kw {
	case "line-rate":
		if len(args) != 2 {
			return fmt.Errorf("usage: set class-of-service line-rate <kbps>")
		}
		n, err := parseIntRange(args[1], 1, 100000000, "line-rate")
		if err != nil {
			return err
		}
		q.LineRate = n
		return nil
	case "default-forwarding-class":
		if len(args) != 2 || !identRe.MatchString(args[1]) {
			return fmt.Errorf("usage: set class-of-service default-forwarding-class <name>")
		}
		q.DefaultForwardingClass = args[1]
		return nil
	case "forwarding-class":
		if len(args) < 2 || !identRe.MatchString(args[1]) {
			return fmt.Errorf("usage: set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]")
		}
		return c.setQoSForwardingClass(args[1], args[2:])
	case "classifier":
		if len(args) < 2 || !identRe.MatchString(args[1]) {
			return fmt.Errorf("usage: set class-of-service classifier <name> [protocol <proto>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>")
		}
		return c.setQoSClassifier(args[1], args[2:])
	}
	return nil
}

func (c *Config) setQoSForwardingClass(name string, rest []string) error {
	q := c.ensureQoS()
	fc := q.ForwardingClasses[name]
	if fc == nil {
		fc = &ForwardingClass{QueueLimit: DefaultQoSQueueLimit}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "queue", "priority", "dscp", "rate", "burst", "police-rate", "police-burst", "queue-limit")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "queue":
			n, err := parseIntRange(val, 0, 7, "queue")
			if err != nil {
				return err
			}
			fc.Queue = n
		case "priority":
			n, err := parseIntRange(val, 0, 7, "priority")
			if err != nil {
				return err
			}
			fc.Priority = n
		case "dscp":
			n, err := parseIntRange(val, 0, 63, "dscp")
			if err != nil {
				return err
			}
			fc.DSCP = intPtr(n)
		case "rate":
			n, err := parseIntRange(val, 0, 100000000, "rate")
			if err != nil {
				return err
			}
			fc.Rate = n
		case "burst":
			n, err := parseIntRange(val, 1, 1000000000, "burst")
			if err != nil {
				return err
			}
			fc.Burst = n
		case "police-rate":
			n, err := parseIntRange(val, 0, 100000000, "police-rate")
			if err != nil {
				return err
			}
			fc.PoliceRate = n
		case "police-burst":
			n, err := parseIntRange(val, 1, 1000000000, "police-burst")
			if err != nil {
				return err
			}
			fc.PoliceBurst = n
		case "queue-limit":
			n, err := parseIntRange(val, 1, 1000000000, "queue-limit")
			if err != nil {
				return err
			}
			fc.QueueLimit = n
		}
	}
	q.ForwardingClasses[name] = fc
	return nil
}

func (c *Config) setQoSClassifier(name string, rest []string) error {
	q := c.ensureQoS()
	cl := q.Classifiers[name]
	if cl == nil {
		cl = &QoSClassifier{Protocol: "any"}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "protocol", "destination-port", "source-address", "destination-address", "dscp", "forwarding-class")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "protocol":
			p, err := resolveKeyword(strings.ToLower(val), qosProtocols...)
			if err != nil {
				return err
			}
			cl.Protocol = p
		case "destination-port":
			n, err := parseIntRange(val, 0, 65535, "destination-port")
			if err != nil {
				return err
			}
			cl.DestinationPort = n
		case "source-address":
			if validateCIDR(val) != nil {
				return fmt.Errorf("invalid classifier source-address %q", val)
			}
			cl.SourceAddress = normalizeCIDR(val)
		case "destination-address":
			if validateCIDR(val) != nil {
				return fmt.Errorf("invalid classifier destination-address %q", val)
			}
			cl.DestinationAddress = normalizeCIDR(val)
		case "dscp":
			n, err := parseIntRange(val, 0, 63, "dscp")
			if err != nil {
				return err
			}
			cl.DSCP = intPtr(n)
		case "forwarding-class":
			if !identRe.MatchString(val) {
				return fmt.Errorf("invalid forwarding-class %q", val)
			}
			cl.ForwardingClass = val
		}
	}
	q.Classifiers[name] = cl
	return nil
}

func (c *Config) deleteClassOfService(args []string) error {
	if c.QoS == nil {
		return nil
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: delete class-of-service line-rate | default-forwarding-class | forwarding-class <name> | classifier <name>")
	}
	kw, err := resolveKeyword(args[0], "line-rate", "default-forwarding-class", "forwarding-class", "classifier")
	if err != nil {
		return err
	}
	q := c.QoS
	switch kw {
	case "line-rate":
		if len(args) != 1 {
			return fmt.Errorf("usage: delete class-of-service line-rate")
		}
		q.LineRate = DefaultQoSLineRate
	case "default-forwarding-class":
		if len(args) != 1 {
			return fmt.Errorf("usage: delete class-of-service default-forwarding-class")
		}
		q.DefaultForwardingClass = ""
	case "forwarding-class":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete class-of-service forwarding-class <name>")
		}
		if _, ok := q.ForwardingClasses[args[1]]; !ok {
			return fmt.Errorf("forwarding-class %q not found", args[1])
		}
		delete(q.ForwardingClasses, args[1])
	case "classifier":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete class-of-service classifier <name>")
		}
		if _, ok := q.Classifiers[args[1]]; !ok {
			return fmt.Errorf("classifier %q not found", args[1])
		}
		delete(q.Classifiers, args[1])
	}
	if q.Empty() {
		c.QoS = nil
	}
	return nil
}

func (c *Config) normalizeQoS() {
	if c.QoS == nil {
		return
	}
	q := c.QoS
	if q.LineRate == 0 {
		q.LineRate = DefaultQoSLineRate
	}
	q.DefaultForwardingClass = strings.TrimSpace(q.DefaultForwardingClass)
	for name, fc := range q.ForwardingClasses {
		if fc == nil {
			continue
		}
		if fc.QueueLimit == 0 {
			fc.QueueLimit = DefaultQoSQueueLimit
		}
		if fc.Rate > 0 && fc.Burst == 0 {
			fc.Burst = DefaultQoSBurst
		}
		if fc.PoliceRate > 0 && fc.PoliceBurst == 0 {
			fc.PoliceBurst = DefaultQoSBurst
		}
		q.ForwardingClasses[name] = fc
	}
	for name, cl := range q.Classifiers {
		if cl == nil {
			continue
		}
		cl.Protocol = strings.ToLower(strings.TrimSpace(cl.Protocol))
		if cl.Protocol == "" {
			cl.Protocol = "any"
		}
		cl.ForwardingClass = strings.TrimSpace(cl.ForwardingClass)
		cl.SourceAddress = normalizeCIDR(cl.SourceAddress)
		cl.DestinationAddress = normalizeCIDR(cl.DestinationAddress)
		q.Classifiers[name] = cl
	}
}

func (c Config) validateQoS() error {
	if c.QoS == nil {
		return nil
	}
	q := c.QoS
	if q.LineRate < 1 || q.LineRate > 100000000 {
		return fmt.Errorf("class-of-service line-rate must be 1..100000000 kbps")
	}
	for name, fc := range q.ForwardingClasses {
		where := fmt.Sprintf("forwarding-class %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if fc == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if fc.Queue < 0 || fc.Queue > 7 {
			return fmt.Errorf("%s: queue must be 0..7", where)
		}
		if fc.Priority < 0 || fc.Priority > 7 {
			return fmt.Errorf("%s: priority must be 0..7", where)
		}
		if fc.DSCP != nil && (*fc.DSCP < 0 || *fc.DSCP > 63) {
			return fmt.Errorf("%s: dscp must be 0..63", where)
		}
		if fc.Rate < 0 || fc.Rate > 100000000 {
			return fmt.Errorf("%s: rate must be 0..100000000 kbps", where)
		}
		if fc.Burst < 0 || fc.Burst > 1000000000 {
			return fmt.Errorf("%s: burst must be 1..1000000000 bytes", where)
		}
		if fc.Rate > 0 && fc.Burst < 1 {
			return fmt.Errorf("%s: burst must be positive when rate is set", where)
		}
		if fc.PoliceRate < 0 || fc.PoliceRate > 100000000 {
			return fmt.Errorf("%s: police-rate must be 0..100000000 kbps", where)
		}
		if fc.PoliceBurst < 0 || fc.PoliceBurst > 1000000000 {
			return fmt.Errorf("%s: police-burst must be 1..1000000000 bytes", where)
		}
		if fc.PoliceRate > 0 && fc.PoliceBurst < 1 {
			return fmt.Errorf("%s: police-burst must be positive when police-rate is set", where)
		}
		if fc.QueueLimit < 1 || fc.QueueLimit > 1000000000 {
			return fmt.Errorf("%s: queue-limit must be 1..1000000000 bytes", where)
		}
	}
	if q.DefaultForwardingClass != "" {
		if !identRe.MatchString(q.DefaultForwardingClass) {
			return fmt.Errorf("class-of-service default-forwarding-class: invalid name %q", q.DefaultForwardingClass)
		}
		if _, ok := q.ForwardingClasses[q.DefaultForwardingClass]; !ok {
			return fmt.Errorf("class-of-service default-forwarding-class references undefined forwarding-class %q", q.DefaultForwardingClass)
		}
	}
	for name, cl := range q.Classifiers {
		where := fmt.Sprintf("classifier %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if cl == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		proto := strings.ToLower(cl.Protocol)
		valid := false
		for _, p := range qosProtocols {
			if proto == p {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("%s: unsupported protocol %q", where, cl.Protocol)
		}
		if cl.DestinationPort < 0 || cl.DestinationPort > 65535 {
			return fmt.Errorf("%s: destination-port must be 0..65535", where)
		}
		if cl.DestinationPort != 0 && proto != "any" && proto != "tcp" && proto != "udp" {
			return fmt.Errorf("%s: destination-port is only valid for tcp/udp/any", where)
		}
		if cl.SourceAddress != "" && validateCIDR(cl.SourceAddress) != nil {
			return fmt.Errorf("%s: invalid source-address %q", where, cl.SourceAddress)
		}
		if cl.DestinationAddress != "" && validateCIDR(cl.DestinationAddress) != nil {
			return fmt.Errorf("%s: invalid destination-address %q", where, cl.DestinationAddress)
		}
		if cl.DSCP != nil && (*cl.DSCP < 0 || *cl.DSCP > 63) {
			return fmt.Errorf("%s: dscp must be 0..63", where)
		}
		if cl.ForwardingClass == "" {
			return fmt.Errorf("%s: forwarding-class is required", where)
		}
		if _, ok := q.ForwardingClasses[cl.ForwardingClass]; !ok {
			return fmt.Errorf("%s: references undefined forwarding-class %q", where, cl.ForwardingClass)
		}
	}
	return nil
}

// RenderQoSSet renders set commands for class-of-service.
func (c Config) RenderQoSSet() string {
	if c.QoS == nil || c.QoS.Empty() {
		return ""
	}
	q := c.QoS
	var b strings.Builder
	if q.LineRate != 0 && q.LineRate != DefaultQoSLineRate {
		fmt.Fprintf(&b, "set class-of-service line-rate %d\n", q.LineRate)
	}
	if q.DefaultForwardingClass != "" {
		fmt.Fprintf(&b, "set class-of-service default-forwarding-class %s\n", q.DefaultForwardingClass)
	}
	for _, name := range sortedKeys(q.ForwardingClasses) {
		fc := q.ForwardingClasses[name]
		if fc == nil {
			continue
		}
		fmt.Fprintf(&b, "set class-of-service forwarding-class %s", name)
		if fc.Queue != 0 {
			fmt.Fprintf(&b, " queue %d", fc.Queue)
		}
		if fc.Priority != 0 {
			fmt.Fprintf(&b, " priority %d", fc.Priority)
		}
		if fc.DSCP != nil {
			fmt.Fprintf(&b, " dscp %d", *fc.DSCP)
		}
		if fc.Rate != 0 {
			fmt.Fprintf(&b, " rate %d", fc.Rate)
		}
		if fc.Burst != 0 {
			fmt.Fprintf(&b, " burst %d", fc.Burst)
		}
		if fc.PoliceRate != 0 {
			fmt.Fprintf(&b, " police-rate %d", fc.PoliceRate)
		}
		if fc.PoliceBurst != 0 {
			fmt.Fprintf(&b, " police-burst %d", fc.PoliceBurst)
		}
		if fc.QueueLimit != 0 && fc.QueueLimit != DefaultQoSQueueLimit {
			fmt.Fprintf(&b, " queue-limit %d", fc.QueueLimit)
		}
		b.WriteByte('\n')
	}
	for _, name := range sortedKeys(q.Classifiers) {
		cl := q.Classifiers[name]
		if cl == nil {
			continue
		}
		fmt.Fprintf(&b, "set class-of-service classifier %s", name)
		if cl.Protocol != "" && cl.Protocol != "any" {
			fmt.Fprintf(&b, " protocol %s", cl.Protocol)
		}
		if cl.DestinationPort != 0 {
			fmt.Fprintf(&b, " destination-port %d", cl.DestinationPort)
		}
		if cl.SourceAddress != "" {
			fmt.Fprintf(&b, " source-address %s", cl.SourceAddress)
		}
		if cl.DestinationAddress != "" {
			fmt.Fprintf(&b, " destination-address %s", cl.DestinationAddress)
		}
		if cl.DSCP != nil {
			fmt.Fprintf(&b, " dscp %d", *cl.DSCP)
		}
		fmt.Fprintf(&b, " forwarding-class %s\n", cl.ForwardingClass)
	}
	return b.String()
}

func (c Config) renderQoSHuman(b *strings.Builder) {
	if c.QoS == nil || c.QoS.Empty() {
		return
	}
	q := c.QoS
	b.WriteString("class-of-service {\n")
	if q.LineRate != 0 {
		fmt.Fprintf(b, "    line-rate %d;\n", q.LineRate)
	}
	if q.DefaultForwardingClass != "" {
		fmt.Fprintf(b, "    default-forwarding-class %s;\n", q.DefaultForwardingClass)
	}
	for _, name := range sortedKeys(q.ForwardingClasses) {
		fc := q.ForwardingClasses[name]
		if fc == nil {
			continue
		}
		fmt.Fprintf(b, "    forwarding-class %s {\n", name)
		fmt.Fprintf(b, "        queue %d;\n        priority %d;\n", fc.Queue, fc.Priority)
		if fc.DSCP != nil {
			fmt.Fprintf(b, "        dscp %d;\n", *fc.DSCP)
		}
		if fc.Rate != 0 {
			fmt.Fprintf(b, "        rate %d;\n", fc.Rate)
		}
		if fc.Burst != 0 {
			fmt.Fprintf(b, "        burst %d;\n", fc.Burst)
		}
		if fc.PoliceRate != 0 {
			fmt.Fprintf(b, "        police-rate %d;\n", fc.PoliceRate)
		}
		if fc.PoliceBurst != 0 {
			fmt.Fprintf(b, "        police-burst %d;\n", fc.PoliceBurst)
		}
		if fc.QueueLimit != 0 {
			fmt.Fprintf(b, "        queue-limit %d;\n", fc.QueueLimit)
		}
		b.WriteString("    }\n")
	}
	for _, name := range sortedKeys(q.Classifiers) {
		cl := q.Classifiers[name]
		if cl == nil {
			continue
		}
		fmt.Fprintf(b, "    classifier %s {\n", name)
		fmt.Fprintf(b, "        protocol %s;\n", cl.Protocol)
		if cl.DestinationPort != 0 {
			fmt.Fprintf(b, "        destination-port %d;\n", cl.DestinationPort)
		}
		if cl.SourceAddress != "" {
			fmt.Fprintf(b, "        source-address %s;\n", cl.SourceAddress)
		}
		if cl.DestinationAddress != "" {
			fmt.Fprintf(b, "        destination-address %s;\n", cl.DestinationAddress)
		}
		if cl.DSCP != nil {
			fmt.Fprintf(b, "        dscp %d;\n", *cl.DSCP)
		}
		fmt.Fprintf(b, "        forwarding-class %s;\n", cl.ForwardingClass)
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
}

// MatchQoSClassifier reports whether a classifier matches the packet fields.
func (cl QoSClassifier) Matches(protocol string, dstPort int, srcIP, dstIP string, dscp int) bool {
	proto := strings.ToLower(cl.Protocol)
	if proto != "" && proto != "any" && proto != strings.ToLower(protocol) {
		return false
	}
	if cl.DestinationPort != 0 && cl.DestinationPort != dstPort {
		return false
	}
	if cl.DSCP != nil && *cl.DSCP != dscp {
		return false
	}
	if cl.SourceAddress != "" && !ipMatchesEntry(srcIP, cl.SourceAddress) {
		return false
	}
	if cl.DestinationAddress != "" && !ipMatchesEntry(dstIP, cl.DestinationAddress) {
		return false
	}
	return true
}

func ipMatchesEntry(ipText, entry string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipText))
	if ip == nil {
		return false
	}
	if parsed := net.ParseIP(entry); parsed != nil {
		return parsed.Equal(ip)
	}
	_, network, err := net.ParseCIDR(entry)
	if err != nil {
		return false
	}
	return network.Contains(ip)
}
