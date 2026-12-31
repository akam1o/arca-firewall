// Package pki validates certificate chains, CRLs and expiration/renewal state
// for management TLS services and VPN certificates.
package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// ParseCertificatesPEM parses one or more PEM certificates, falling back to a
// single DER certificate.
func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse certificate: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("no certificates found")
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// ParseCRLs parses one or more PEM CRLs, falling back to a single DER CRL.
func ParseCRLs(data []byte) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type == "X509 CRL" || block.Type == "CRL" {
			crl, err := x509.ParseRevocationList(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse CRL: %w", err)
			}
			crls = append(crls, crl)
		}
	}
	if len(crls) == 0 {
		crl, err := x509.ParseRevocationList(data)
		if err != nil {
			return nil, fmt.Errorf("no CRL found")
		}
		crls = append(crls, crl)
	}
	return crls, nil
}

// LoadCertificatesFile loads certificates from a file.
func LoadCertificatesFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate %s: %w", path, err)
	}
	return ParseCertificatesPEM(data)
}

// LoadCRLsFile loads CRLs from a file.
func LoadCRLsFile(path string) ([]*x509.RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CRL %s: %w", path, err)
	}
	return ParseCRLs(data)
}

// ValidateCRL verifies the CRL signature against the issuing CA and rejects
// not-yet-valid or expired CRLs.
func ValidateCRL(crl *x509.RevocationList, issuer *x509.Certificate, now time.Time) error {
	if crl == nil || issuer == nil {
		return fmt.Errorf("CRL and issuer are required")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("CRL signature verification failed: %w", err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !crl.ThisUpdate.IsZero() && now.Before(crl.ThisUpdate) {
		return fmt.Errorf("CRL is not yet valid (this-update %s)", crl.ThisUpdate.Format(time.RFC3339))
	}
	if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return fmt.Errorf("CRL expired at %s", crl.NextUpdate.Format(time.RFC3339))
	}
	return nil
}

// VerifyCertificate validates a leaf certificate against root/intermediate
// CAs, checks expiration/validity, validates CRLs and rejects revoked serials.
func VerifyCertificate(cert *x509.Certificate, roots, intermediates []*x509.Certificate, crls []*x509.RevocationList, usage x509.ExtKeyUsage, now time.Time) error {
	if cert == nil {
		return fmt.Errorf("certificate is required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	rootPool := x509.NewCertPool()
	for _, c := range roots {
		rootPool.AddCert(c)
	}
	if len(roots) == 0 {
		return fmt.Errorf("no CA certificates configured")
	}
	interPool := x509.NewCertPool()
	for _, c := range intermediates {
		interPool.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	}
	chains, err := cert.Verify(opts)
	if err != nil {
		if strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "not yet valid") {
			return fmt.Errorf("certificate validity check failed: %w", err)
		}
		return fmt.Errorf("certificate chain verification failed: %w", err)
	}
	if len(crls) > 0 {
		issuers := append(append([]*x509.Certificate(nil), roots...), intermediates...)
		for _, crl := range crls {
			// Find the issuer certificate for this CRL.
			var issuer *x509.Certificate
			for _, candidate := range issuers {
				if crl.CheckSignatureFrom(candidate) == nil {
					issuer = candidate
					break
				}
			}
			if issuer == nil {
				return fmt.Errorf("CRL signature verification failed: no matching issuer CA")
			}
			if err := ValidateCRL(crl, issuer, now); err != nil {
				return err
			}
			for _, entry := range crl.RevokedCertificateEntries {
				if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return fmt.Errorf("certificate serial %s is revoked", cert.SerialNumber.Text(16))
				}
			}
		}
	}
	// Ensure every chain terminated in a configured root.
	_ = chains
	return nil
}

// LoadKeyPair loads and validates a certificate/key pair.
func LoadKeyPair(certFile, keyFile string) (*x509.Certificate, []byte, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read certificate %s: %w", certFile, err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read private key %s: %w", keyFile, err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate/key pair %s %s: %w", certFile, keyFile, err)
	}
	if len(pair.Certificate) == 0 {
		return nil, nil, fmt.Errorf("certificate %s contains no leaf certificate", certFile)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	return leaf, keyPEM, nil
}

// ExpiryStatus reports certificate validity and expiration window.
type ExpiryStatus struct {
	NotBefore     time.Time
	NotAfter      time.Time
	DaysRemaining int
	Expired       bool
	NotYetValid   bool
	ExpiringSoon  bool
}

// CheckExpiry checks certificate validity and whether it expires within
// warnDays.
func CheckExpiry(cert *x509.Certificate, warnDays int, now time.Time) (ExpiryStatus, error) {
	if cert == nil {
		return ExpiryStatus{}, fmt.Errorf("certificate is required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	st := ExpiryStatus{NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
	remaining := cert.NotAfter.Sub(now)
	if remaining <= 0 {
		st.Expired = true
		st.DaysRemaining = 0
		return st, fmt.Errorf("certificate %q expired at %s", cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339))
	}
	st.DaysRemaining = int(remaining / (24 * time.Hour))
	if !cert.NotBefore.IsZero() && now.Before(cert.NotBefore) {
		st.NotYetValid = true
		return st, fmt.Errorf("certificate %q is not valid before %s", cert.Subject.CommonName, cert.NotBefore.Format(time.RFC3339))
	}
	if warnDays > 0 && remaining <= time.Duration(warnDays)*24*time.Hour {
		st.ExpiringSoon = true
	}
	return st, nil
}

// Alert is one PKI alert generated by a check.
type Alert struct {
	Name    string
	Kind    string // expiring, expired, invalid, renewed
	Message string
}

// CAStatus describes one configured CA bundle and its CRLs.
type CAStatus struct {
	Name          string
	Subject       string
	NotAfter      time.Time
	DaysRemaining int
	Expired       bool
	ExpiringSoon  bool
	CRLs          int
	CRLNextUpdate time.Time
	Valid         bool
	Error         string
}

// CertificateStatus describes one configured local certificate.
type CertificateStatus struct {
	Name          string
	Subject       string
	Issuer        string
	Serial        string
	NotBefore     time.Time
	NotAfter      time.Time
	DaysRemaining int
	Expired       bool
	ExpiringSoon  bool
	Services      []string
	CA            string
	Valid         bool
	Error         string
}

// Report is the result of one PKI check.
type Report struct {
	Now          time.Time
	CAs          []CAStatus
	Certificates []CertificateStatus
	Alerts       []Alert
	Renewed      []string
	Errors       []string
}

// Manager tracks file fingerprints and produces expiration/renewal reports.
type Manager struct {
	mu           sync.Mutex
	fingerprints map[string]string
}

// NewManager creates a PKI manager.
func NewManager() *Manager {
	return &Manager{fingerprints: map[string]string{}}
}

func fileFingerprint(paths ...string) string {
	h := sha256.New()
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			h.Write([]byte("missing:" + p))
			continue
		}
		h.Write([]byte(p))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Check validates configured CAs/CRLs/certificates, reports expiration alerts
// and detects certificate/CRL renewals by file content changes.
func (m *Manager) Check(cfg config.Config, now time.Time) Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	report := Report{Now: now}
	if m.fingerprints == nil {
		m.fingerprints = map[string]string{}
	}
	if cfg.PKI == nil {
		return report
	}
	caCerts := map[string][]*x509.Certificate{}
	caCRLs := map[string][]*x509.RevocationList{}
	for _, name := range sortedMapKeys(cfg.PKI.CAs) {
		ca := cfg.PKI.CAs[name]
		st := CAStatus{Name: name}
		if ca == nil {
			st.Error = "empty CA configuration"
			report.CAs = append(report.CAs, st)
			report.Errors = append(report.Errors, fmt.Sprintf("pki ca %s: %s", name, st.Error))
			continue
		}
		certs, err := LoadCertificatesFile(ca.CertificateFile)
		if err != nil {
			st.Error = err.Error()
			report.CAs = append(report.CAs, st)
			report.Errors = append(report.Errors, fmt.Sprintf("pki ca %s: %v", name, err))
			continue
		}
		caCerts[name] = certs
		primary := certs[0]
		st.Subject = primary.Subject.CommonName
		st.NotAfter = primary.NotAfter
		exp, expErr := CheckExpiry(primary, ca.WarnDays, now)
		st.DaysRemaining = exp.DaysRemaining
		st.Expired = exp.Expired
		st.ExpiringSoon = exp.ExpiringSoon
		if expErr != nil {
			st.Error = expErr.Error()
			report.Alerts = append(report.Alerts, Alert{Name: "ca/" + name, Kind: "expired", Message: expErr.Error()})
		} else if exp.ExpiringSoon {
			msg := fmt.Sprintf("CA %s expires in %d day(s) at %s", name, exp.DaysRemaining, primary.NotAfter.Format(time.RFC3339))
			report.Alerts = append(report.Alerts, Alert{Name: "ca/" + name, Kind: "expiring", Message: msg})
		}
		if ca.CRLFile != "" {
			crls, err := LoadCRLsFile(ca.CRLFile)
			if err != nil {
				if st.Error == "" {
					st.Error = err.Error()
				} else {
					st.Error += "; " + err.Error()
				}
				report.Errors = append(report.Errors, fmt.Sprintf("pki ca %s: %v", name, err))
			} else {
				st.CRLs = len(crls)
				var minNext time.Time
				for _, crl := range crls {
					if err := ValidateCRL(crl, primary, now); err != nil {
						st.Error = err.Error()
						report.Errors = append(report.Errors, fmt.Sprintf("pki ca %s CRL: %v", name, err))
						report.Alerts = append(report.Alerts, Alert{Name: "ca/" + name, Kind: "invalid", Message: err.Error()})
						continue
					}
					if !crl.NextUpdate.IsZero() && (minNext.IsZero() || crl.NextUpdate.Before(minNext)) {
						minNext = crl.NextUpdate
					}
				}
				st.CRLNextUpdate = minNext
				caCRLs[name] = crls
			}
		}
		st.Valid = st.Error == ""
		key := "ca/" + name
		fp := fileFingerprint(ca.CertificateFile, ca.CRLFile)
		if old := m.fingerprints[key]; old != "" && old != fp && st.Valid {
			report.Renewed = append(report.Renewed, "ca/"+name)
		}
		m.fingerprints[key] = fp
		report.CAs = append(report.CAs, st)
	}

	for _, name := range sortedMapKeys(cfg.PKI.Certificates) {
		certCfg := cfg.PKI.Certificates[name]
		st := CertificateStatus{Name: name}
		if certCfg == nil {
			st.Error = "empty certificate configuration"
			report.Certificates = append(report.Certificates, st)
			report.Errors = append(report.Errors, fmt.Sprintf("pki local %s: %s", name, st.Error))
			continue
		}
		st.Services = append([]string(nil), certCfg.Services...)
		st.CA = certCfg.CA
		leaf, _, err := LoadKeyPair(certCfg.CertificateFile, certCfg.PrivateKeyFile)
		if err != nil {
			st.Error = err.Error()
			report.Certificates = append(report.Certificates, st)
			report.Errors = append(report.Errors, fmt.Sprintf("pki local %s: %v", name, err))
			report.Alerts = append(report.Alerts, Alert{Name: name, Kind: "invalid", Message: err.Error()})
			continue
		}
		st.Subject = leaf.Subject.CommonName
		st.Issuer = leaf.Issuer.CommonName
		st.Serial = leaf.SerialNumber.Text(16)
		st.NotBefore = leaf.NotBefore
		st.NotAfter = leaf.NotAfter
		exp, expErr := CheckExpiry(leaf, certCfg.WarnDays, now)
		st.DaysRemaining = exp.DaysRemaining
		st.Expired = exp.Expired
		st.ExpiringSoon = exp.ExpiringSoon
		if expErr != nil {
			st.Error = expErr.Error()
			report.Alerts = append(report.Alerts, Alert{Name: name, Kind: "expired", Message: expErr.Error()})
			report.Errors = append(report.Errors, fmt.Sprintf("pki local %s: %v", name, expErr))
		} else if exp.ExpiringSoon {
			msg := fmt.Sprintf("certificate %s expires in %d day(s) at %s", name, exp.DaysRemaining, leaf.NotAfter.Format(time.RFC3339))
			report.Alerts = append(report.Alerts, Alert{Name: name, Kind: "expiring", Message: msg})
		}
		if certCfg.CA != "" && st.Error == "" {
			roots, ok := caCerts[certCfg.CA]
			if !ok {
				st.Error = fmt.Sprintf("CA %q is not available or invalid", certCfg.CA)
			} else {
				crls := caCRLs[certCfg.CA]
				if certCfg.CRLFile != "" {
					if parsed, err := LoadCRLsFile(certCfg.CRLFile); err != nil {
						st.Error = err.Error()
					} else {
						crls = parsed
					}
				}
				if st.Error == "" {
					if err := VerifyCertificate(leaf, roots, nil, crls, x509.ExtKeyUsageAny, now); err != nil {
						st.Error = err.Error()
					}
				}
			}
		}
		if st.Error != "" {
			report.Errors = append(report.Errors, fmt.Sprintf("pki local %s: %s", name, st.Error))
			if st.Error != "" && !st.Expired {
				report.Alerts = append(report.Alerts, Alert{Name: name, Kind: "invalid", Message: st.Error})
			}
		}
		st.Valid = st.Error == ""
		key := "cert/" + name
		fp := fileFingerprint(certCfg.CertificateFile, certCfg.PrivateKeyFile)
		if old := m.fingerprints[key]; old != "" && old != fp && st.Valid {
			report.Renewed = append(report.Renewed, name)
			report.Alerts = append(report.Alerts, Alert{Name: name, Kind: "renewed", Message: fmt.Sprintf("certificate %s renewed (valid until %s)", name, leaf.NotAfter.Format(time.RFC3339))})
		}
		m.fingerprints[key] = fp
		report.Certificates = append(report.Certificates, st)
	}
	return report
}
