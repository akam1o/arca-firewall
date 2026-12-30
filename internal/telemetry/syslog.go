// Package telemetry implements IPFIX flow export and Syslog session logging.
package telemetry

import (
	"fmt"
	"net"
	"os"
	"time"
)

// SyslogSender sends RFC5424-style messages over UDP or TCP.
type SyslogSender struct {
	Network      string
	Address      string
	FacilityCode int
	Hostname     string
	AppName      string
}

// FormatSyslog formats one RFC5424 message.
func FormatSyslog(facility, severity int, t time.Time, hostname, app, msg string) string {
	pri := facility*8 + severity
	if hostname == "" {
		hostname = "localhost"
	}
	if app == "" {
		app = "arca-firewall"
	}
	return fmt.Sprintf("<%d>1 %s %s %s - - - %s", pri, t.UTC().Format(time.RFC3339), hostname, app, msg)
}

// Send transmits one syslog message.
func (s *SyslogSender) Send(message string, t time.Time) error {
	network := s.Network
	if network == "" {
		network = "udp"
	}
	hostname := s.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	line := FormatSyslog(s.FacilityCode, 6, t, hostname, s.AppName, message)
	conn, err := net.DialTimeout(network, s.Address, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte(line + "\n"))
	return err
}
