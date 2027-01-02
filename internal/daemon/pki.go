package daemon

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/pki"
)

type pkiReloader struct {
	name string
	fn   func() error
}

// AddPKIReloader registers a management-service TLS reload callback invoked
// after a certificate or CA/CRL renewal.
func (e *Engine) AddPKIReloader(name string, fn func() error) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pkiReloaders = append(e.pkiReloaders, pkiReloader{name: name, fn: fn})
}

func (e *Engine) validatePKILocked(cfg config.Config) error {
	if cfg.PKI == nil || cfg.PKI.Empty() {
		return nil
	}
	report := pki.NewManager().Check(cfg, e.now())
	if len(report.Errors) > 0 {
		return fmt.Errorf("pki validation failed: %s", strings.Join(report.Errors, "; "))
	}
	return nil
}

func (e *Engine) pkiReportLocked() pki.Report {
	cfg := e.activeConfigLocked()
	if cfg.PKI == nil || cfg.PKI.Empty() {
		return pki.Report{}
	}
	return pki.NewManager().Check(cfg, e.now())
}

// PollPKI checks certificate chains/CRLs/expiration and triggers management
// TLS reloads and VPN reconnects after certificate renewal.
func (e *Engine) PollPKI() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pollPKILocked()
}

func (e *Engine) pollPKILocked() {
	cfg := e.activeConfigLocked()
	if cfg.PKI == nil || cfg.PKI.Empty() {
		e.LastPKIReport = pki.Report{}
		return
	}
	if e.PKIManager == nil {
		e.PKIManager = pki.NewManager()
	}
	report := e.PKIManager.Check(cfg, e.now())
	e.LastPKIReport = report
	for _, alert := range report.Alerts {
		switch alert.Kind {
		case "expiring", "expired", "invalid", "renewed":
			e.Logger.Printf("pki %s: %s: %s", alert.Kind, alert.Name, alert.Message)
		}
	}
	for _, renewed := range report.Renewed {
		if strings.HasPrefix(renewed, "ca/") {
			e.reloadPKIServicesLocked("management", cfg)
			continue
		}
		cert := cfg.PKI.Certificates[renewed]
		if cert == nil {
			continue
		}
		services := cert.Services
		if len(services) == 0 {
			services = []string{"management"}
		}
		for _, svc := range services {
			if svc == "vpn" {
				e.reconnectPKIVPNLocked(cfg)
				continue
			}
			e.reloadPKIServicesLocked(svc, cfg)
		}
	}
}

func (e *Engine) reloadPKIServicesLocked(service string, cfg config.Config) {
	for _, r := range e.pkiReloaders {
		if service != "management" && service != "auth" && r.name != service {
			continue
		}
		if err := r.fn(); err != nil {
			e.PKIReloadError = fmt.Sprintf("%s: %v", r.name, err)
			e.Logger.Printf("pki reload %s: %v", r.name, err)
			continue
		}
		if strings.HasPrefix(e.PKIReloadError, r.name+": ") {
			e.PKIReloadError = ""
		}
		e.PKIReloads++
		e.Logger.Printf("pki reload %s complete", r.name)
	}
}

func (e *Engine) reconnectPKIVPNLocked(cfg config.Config) {
	var err error
	if e.PKIVPNReconnect != nil {
		err = e.PKIVPNReconnect(cfg)
	} else if rc, ok := e.DP.(interface{ ReconnectVPN(config.Config) error }); ok {
		err = rc.ReconnectVPN(cfg)
	} else {
		err = e.DP.Apply(cfg, config.NewDefault())
	}
	if err != nil {
		e.PKIVPNError = err.Error()
		e.Logger.Printf("pki VPN reconnect failed: %v", err)
		return
	}
	e.PKIVPNError = ""
	e.PKIVPNReconnects++
	e.Logger.Printf("pki VPN reconnect complete")
}

func (e *Engine) showPKILocked() (string, error) {
	cfg := e.activeConfigLocked()
	if cfg.PKI == nil || cfg.PKI.Empty() {
		return "PKI: disabled\n", nil
	}
	report := e.pkiReportLocked()
	var b strings.Builder
	b.WriteString("PKI:\n")
	fmt.Fprintf(&b, "  CAs: %d\n", len(report.CAs))
	caStatus := append([]pki.CAStatus(nil), report.CAs...)
	sort.Slice(caStatus, func(i, j int) bool { return caStatus[i].Name < caStatus[j].Name })
	for _, st := range caStatus {
		fmt.Fprintf(&b, "    %s subject=%s expires=%s days=%d crls=%d", st.Name, st.Subject, st.NotAfter.Format("2006-01-02T15:04:05Z07:00"), st.DaysRemaining, st.CRLs)
		if !st.CRLNextUpdate.IsZero() {
			fmt.Fprintf(&b, " crl-next=%s", st.CRLNextUpdate.Format("2006-01-02T15:04:05Z07:00"))
		}
		fmt.Fprintf(&b, " valid=%v", st.Valid)
		if st.Error != "" {
			fmt.Fprintf(&b, " error=%q", st.Error)
		}
		b.WriteByte('\n')
	}
	certStatus := append([]pki.CertificateStatus(nil), report.Certificates...)
	sort.Slice(certStatus, func(i, j int) bool { return certStatus[i].Name < certStatus[j].Name })
	fmt.Fprintf(&b, "  local certificates: %d\n", len(certStatus))
	for _, st := range certStatus {
		fmt.Fprintf(&b, "    %s subject=%s issuer=%s serial=%s expires=%s days=%d services=%s",
			st.Name, st.Subject, st.Issuer, st.Serial, st.NotAfter.Format("2006-01-02T15:04:05Z07:00"), st.DaysRemaining, strings.Join(st.Services, ","))
		if st.CA != "" {
			fmt.Fprintf(&b, " ca=%s", st.CA)
		}
		fmt.Fprintf(&b, " valid=%v", st.Valid)
		if st.Expired {
			b.WriteString(" expired=true")
		} else if st.ExpiringSoon {
			b.WriteString(" expiring-soon=true")
		}
		if st.Error != "" {
			fmt.Fprintf(&b, " error=%q", st.Error)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "  alerts: %d\n", len(report.Alerts))
	for _, a := range report.Alerts {
		fmt.Fprintf(&b, "    [%s] %s: %s\n", a.Kind, a.Name, a.Message)
	}
	fmt.Fprintf(&b, "  errors: %d\n", len(report.Errors))
	for _, errText := range report.Errors {
		fmt.Fprintf(&b, "    %s\n", errText)
	}
	if !e.LastPKIReport.Now.IsZero() {
		fmt.Fprintf(&b, "  last-check: %s renewed=%d reloads=%d vpn-reconnects=%d\n",
			e.LastPKIReport.Now.Format("2006-01-02T15:04:05Z07:00"), len(e.LastPKIReport.Renewed), e.PKIReloads, e.PKIVPNReconnects)
	}
	if e.PKIReloadError != "" {
		fmt.Fprintf(&b, "  reload-error: %s\n", e.PKIReloadError)
	}
	if e.PKIVPNError != "" {
		fmt.Fprintf(&b, "  vpn-error: %s\n", e.PKIVPNError)
	}
	return b.String(), nil
}
