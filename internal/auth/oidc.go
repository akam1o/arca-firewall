package auth

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

type jwkKey struct {
	KID string
	N   *big.Int
	E   int
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func fetchJWKS(client *http.Client, url string) ([]jwkKey, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []jwkKey
	for _, k := range doc.Keys {
		if k.Kty != "" && k.Kty != "RSA" {
			continue
		}
		nb, err := b64urlDecode(k.N)
		if err != nil || len(nb) == 0 {
			continue
		}
		eb, err := b64urlDecode(k.E)
		if err != nil || len(eb) == 0 {
			continue
		}
		e := 0
		for _, b := range eb {
			e = (e << 8) | int(b)
		}
		if e == 0 {
			continue
		}
		out = append(out, jwkKey{KID: k.Kid, N: new(big.Int).SetBytes(nb), E: e})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("jwks %s has no RSA keys", url)
	}
	return out, nil
}

func (s *Service) getJWKS(provider config.OIDCProvider) ([]jwkKey, error) {
	url := strings.TrimSpace(provider.JWKSURL)
	if url == "" {
		// Try OpenID discovery, then common JWKS path.
		disco := strings.TrimRight(provider.Issuer, "/") + "/.well-known/openid-configuration"
		resp, err := s.client.Get(disco)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var d struct {
					JWKSURI string `json:"jwks_uri"`
				}
				if json.Unmarshal(body, &d) == nil && d.JWKSURI != "" {
					url = d.JWKSURI
				}
			}
		}
		if url == "" {
			url = strings.TrimRight(provider.Issuer, "/") + "/.well-known/jwks.json"
		}
	}
	now := time.Now()
	s.mu.Lock()
	if c, ok := s.jwks[url]; ok && now.Before(c.expires) {
		keys := append([]jwkKey(nil), c.keys...)
		s.mu.Unlock()
		return keys, nil
	}
	s.mu.Unlock()
	keys, err := fetchJWKS(s.client, url)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.jwks[url] = cachedJWKS{keys: keys, expires: now.Add(5 * time.Minute)}
	s.mu.Unlock()
	return keys, nil
}

func hashForAlg(alg string) (crypto.Hash, func() hash.Hash, error) {
	switch alg {
	case "RS256":
		return crypto.SHA256, sha256.New, nil
	case "RS384":
		return crypto.SHA384, sha512.New384, nil
	case "RS512":
		return crypto.SHA512, sha512.New, nil
	default:
		return 0, nil, fmt.Errorf("unsupported JWT alg %q", alg)
	}
}

func verifyJWT(keys []jwkKey, token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT")
	}
	headBytes, err := b64urlDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header")
	}
	var head jwtHeader
	if err := json.Unmarshal(headBytes, &head); err != nil {
		return nil, fmt.Errorf("invalid JWT header")
	}
	ch, hf, err := hashForAlg(head.Alg)
	if err != nil {
		return nil, err
	}
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT signature encoding")
	}
	var candidate []jwkKey
	for _, k := range keys {
		if head.Kid == "" || k.KID == "" || k.KID == head.Kid {
			candidate = append(candidate, k)
		}
	}
	if len(candidate) == 0 {
		return nil, fmt.Errorf("no matching JWKS key for kid %q", head.Kid)
	}
	h := hf()
	h.Write([]byte(parts[0] + "." + parts[1]))
	digest := h.Sum(nil)
	verified := false
	for _, k := range candidate {
		pub := &rsa.PublicKey{N: k.N, E: k.E}
		if rsa.VerifyPKCS1v15(pub, ch, digest, sig) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, fmt.Errorf("JWT signature verification failed")
	}
	payload, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("invalid JWT claims")
	}
	return claims, nil
}

func claimString(claims map[string]any, key string) string {
	if v, ok := claims[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func claimStrings(claims map[string]any, key string) []string {
	v, ok := claims[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		return strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func claimNumber(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

func (s *Service) oidcAuthenticate(cfg config.Config, name string, p *config.OIDCProvider, token string) (Identity, error) {
	keys, err := s.getJWKS(*p)
	if err != nil {
		return Identity{}, err
	}
	claims, err := verifyJWT(keys, token)
	if err != nil {
		return Identity{}, err
	}
	now := time.Now().Unix()
	if exp, ok := claimNumber(claims, "exp"); ok {
		if now >= exp {
			return Identity{}, fmt.Errorf("OIDC token expired")
		}
	}
	if nbf, ok := claimNumber(claims, "nbf"); ok && now < nbf {
		return Identity{}, fmt.Errorf("OIDC token not yet valid")
	}
	iss := strings.TrimRight(claimString(claims, "iss"), "/")
	if iss != strings.TrimRight(p.Issuer, "/") {
		return Identity{}, fmt.Errorf("OIDC issuer mismatch")
	}
	if p.ClientID != "" {
		audOK := false
		if aud := claimString(claims, "aud"); aud == p.ClientID {
			audOK = true
		}
		for _, aud := range claimStrings(claims, "aud") {
			if aud == p.ClientID {
				audOK = true
			}
		}
		if !audOK {
			return Identity{}, fmt.Errorf("OIDC audience mismatch")
		}
	}
	userClaim := p.UsernameClaim
	if userClaim == "" {
		userClaim = "preferred_username"
	}
	user := claimString(claims, userClaim)
	if user == "" {
		user = claimString(claims, "email")
	}
	if user == "" {
		user = claimString(claims, "sub")
	}
	if user == "" {
		return Identity{}, fmt.Errorf("OIDC token has no username claim %q", userClaim)
	}
	groupsClaim := p.GroupsClaim
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	groups := claimStrings(claims, groupsClaim)
	role := resolveRole(cfg, user, groups, p.UserRoles, p.GroupRoles)
	return Identity{User: user, Role: role, Provider: "oidc:" + name, Groups: groups}, nil
}
