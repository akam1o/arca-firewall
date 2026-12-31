package daemon

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/qos"
)

// RunQoSSimulation classifies, marks, polices and schedules packets using the
// active class-of-service configuration without changing runtime state.
func (e *Engine) RunQoSSimulation(packets []qos.Packet) (qos.Report, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	engine, err := qos.New(e.activeConfigLocked())
	if err != nil {
		return qos.Report{}, err
	}
	return engine.Process(packets), nil
}

func (e *Engine) showQoSLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if cfg.QoS == nil || cfg.QoS.Empty() {
		return "Class of service: disabled\n", nil
	}
	q := cfg.QoS
	var b strings.Builder
	b.WriteString("Class of service:\n")
	fmt.Fprintf(&b, "  line-rate: %d kbps\n", q.LineRate)
	def := q.DefaultForwardingClass
	if def == "" {
		def = "best-effort"
	}
	fmt.Fprintf(&b, "  default-forwarding-class: %s\n", def)
	fcNames := make([]string, 0, len(q.ForwardingClasses))
	for name := range q.ForwardingClasses {
		fcNames = append(fcNames, name)
	}
	sort.Strings(fcNames)
	fmt.Fprintf(&b, "  forwarding classes: %d\n", len(fcNames))
	for _, name := range fcNames {
		fc := q.ForwardingClasses[name]
		if fc == nil {
			continue
		}
		fmt.Fprintf(&b, "    %s queue=%d priority=%d", name, fc.Queue, fc.Priority)
		if fc.DSCP != nil {
			fmt.Fprintf(&b, " dscp=%d", *fc.DSCP)
		} else {
			b.WriteString(" dscp=preserve")
		}
		if fc.Rate > 0 {
			fmt.Fprintf(&b, " rate=%dkbps", fc.Rate)
			if fc.Burst > 0 {
				fmt.Fprintf(&b, " burst=%d", fc.Burst)
			}
		}
		if fc.PoliceRate > 0 {
			fmt.Fprintf(&b, " police-rate=%dkbps", fc.PoliceRate)
			if fc.PoliceBurst > 0 {
				fmt.Fprintf(&b, " police-burst=%d", fc.PoliceBurst)
			}
		}
		if fc.QueueLimit > 0 {
			fmt.Fprintf(&b, " queue-limit=%d", fc.QueueLimit)
		}
		b.WriteByte('\n')
	}
	clNames := make([]string, 0, len(q.Classifiers))
	for name := range q.Classifiers {
		clNames = append(clNames, name)
	}
	sort.Strings(clNames)
	fmt.Fprintf(&b, "  classifiers: %d\n", len(clNames))
	for _, name := range clNames {
		cl := q.Classifiers[name]
		if cl == nil {
			continue
		}
		proto := cl.Protocol
		if proto == "" {
			proto = "any"
		}
		fmt.Fprintf(&b, "    %s protocol=%s", name, proto)
		if cl.DestinationPort != 0 {
			fmt.Fprintf(&b, " destination-port=%d", cl.DestinationPort)
		}
		if cl.SourceAddress != "" {
			fmt.Fprintf(&b, " source-address=%s", cl.SourceAddress)
		}
		if cl.DestinationAddress != "" {
			fmt.Fprintf(&b, " destination-address=%s", cl.DestinationAddress)
		}
		if cl.DSCP != nil {
			fmt.Fprintf(&b, " dscp=%d", *cl.DSCP)
		}
		fmt.Fprintf(&b, " forwarding-class=%s\n", cl.ForwardingClass)
	}
	return b.String(), nil
}
