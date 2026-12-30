package auth

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

func parseRevocationList(data []byte) (func(*big.Int) bool, error) {
	var lists []*x509.RevocationList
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
			lists = append(lists, crl)
		}
	}
	if len(lists) == 0 {
		// Try DER-encoded CRL.
		crl, err := x509.ParseRevocationList(data)
		if err != nil {
			return nil, fmt.Errorf("CRL file contains no revocation list")
		}
		lists = append(lists, crl)
	}
	now := time.Now()
	return func(serial *big.Int) bool {
		if serial == nil {
			return false
		}
		for _, crl := range lists {
			// If NextUpdate is set and already passed, still treat listed serials
			// as revoked (fail-closed) rather than ignoring the CRL.
			_ = now
			for _, entry := range crl.RevokedCertificateEntries {
				if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
					return true
				}
			}
		}
		return false
	}, nil
}
