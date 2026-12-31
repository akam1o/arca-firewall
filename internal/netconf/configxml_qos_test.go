package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestConfigXMLQoSRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, cmd := range []string{
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 police-rate 300 police-burst 4000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	x := ConfigToXML(c)
	if x.QoS == nil || x.QoS.LineRate != 1000 || len(x.QoS.ForwardingClasses) != 2 || len(x.QoS.Classifiers) != 1 {
		t.Fatalf("QoS XML: %+v", x.QoS)
	}
	back := ConfigFromXML(x)
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
	fc := back.QoS.ForwardingClasses["best-effort"]
	if fc == nil || fc.DSCP == nil || *fc.DSCP != 10 || fc.PoliceRate != 300 || fc.QueueLimit != 6000 {
		t.Fatalf("round-tripped QoS: %+v", back.QoS)
	}
}
