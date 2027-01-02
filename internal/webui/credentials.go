package webui

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	// PasswordHashCost is the bcrypt cost used by HashPassword.
	PasswordHashCost    = 12
	minPasswordHashCost = 10
	maxPasswordHashCost = 16

	loginFreeFailures  = 5
	loginLockBase      = 30 * time.Second
	loginLockMax       = 15 * time.Minute
	loginFailureWindow = 15 * time.Minute
	loginMaxEntries    = 4096
	loginVerifiedTTL   = 10 * time.Minute
	loginVerifiedMax   = 1024
	loginSweepInterval = time.Minute
)

// HashPassword returns the bcrypt hash to store in a users file as
// "username:<hash>".
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("password is empty")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), PasswordHashCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func isBcryptHash(stored string) bool {
	return len(stored) >= 4 && stored[0] == '$' && stored[1] == '2' && (stored[2] == '$' || stored[3] == '$')
}

func checkStoredPassword(stored string) error {
	switch {
	case isBcryptHash(stored):
		cost, err := bcrypt.Cost([]byte(stored))
		if err != nil {
			return fmt.Errorf("invalid bcrypt password hash")
		}
		if cost > maxPasswordHashCost {
			return fmt.Errorf("bcrypt cost %d exceeds the maximum of %d", cost, maxPasswordHashCost)
		}
	case strings.HasPrefix(stored, "sha256:"):
		sum, err := hex.DecodeString(strings.TrimPrefix(stored, "sha256:"))
		if err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("invalid sha256 password")
		}
	}
	return nil
}

// UserWarnings describes users-file entries that should be replaced with a
// bcrypt hash: plaintext and unsalted SHA-256 passwords and low-cost hashes.
func UserWarnings(users map[string]string) []string {
	var out []string
	for name, stored := range users {
		switch {
		case isBcryptHash(stored):
			if cost, err := bcrypt.Cost([]byte(stored)); err == nil && cost < minPasswordHashCost {
				out = append(out, fmt.Sprintf("user %q has a bcrypt hash with cost %d; use cost %d or higher", name, cost, PasswordHashCost))
			}
		case strings.HasPrefix(stored, "sha256:"):
			out = append(out, fmt.Sprintf("user %q has a legacy unsalted sha256 password; replace it with a bcrypt hash", name))
		default:
			out = append(out, fmt.Sprintf("user %q has a legacy plaintext password; replace it with a bcrypt hash", name))
		}
	}
	sort.Strings(out)
	return out
}

func verifyStoredPassword(stored, pass string) bool {
	switch {
	case isBcryptHash(stored):
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(pass)) == nil
	case strings.HasPrefix(stored, "sha256:"):
		want, err := hex.DecodeString(strings.TrimPrefix(stored, "sha256:"))
		if err != nil {
			return false
		}
		sum := sha256.Sum256([]byte(pass))
		return subtle.ConstantTimeCompare(sum[:], want) == 1
	}
	want := sha256.Sum256([]byte(stored))
	got := sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// LoginOutcome is the result of a throttled credential check.
type LoginOutcome int

const (
	LoginRejected LoginOutcome = iota
	LoginLocal
	LoginExternal
	LoginThrottled
)

// LoginResult reports a credential check. RetryAfter is set when the attempt
// was refused without being verified. Lockout describes a lockout started by
// this attempt.
type LoginResult struct {
	Outcome    LoginOutcome
	RetryAfter time.Duration
	Lockout    string
}

type loginFailures struct {
	count int
	last  time.Time
	until time.Time
}

type verifiedLogin struct {
	mac     []byte
	expires time.Time
}

type loginSlot struct {
	ch   chan struct{}
	refs int
}

// LoginGuard verifies users-file passwords and throttles failed logins per
// source address and per user name. All tables are bounded.
type LoginGuard struct {
	users  map[string]string
	now    func() time.Time
	macKey [32]byte

	dummyOnce sync.Once
	dummy     string

	mu        sync.Mutex
	failures  map[string]*loginFailures
	verified  map[string]*verifiedLogin
	slots     map[string]*loginSlot
	lastSweep time.Time
}

// NewLoginGuard returns a guard for the given users-file entries.
func NewLoginGuard(users map[string]string) *LoginGuard {
	g := &LoginGuard{
		users:    users,
		now:      time.Now,
		failures: map[string]*loginFailures{},
		verified: map[string]*verifiedLogin{},
		slots:    map[string]*loginSlot{},
	}
	_, _ = rand.Read(g.macKey[:])
	return g
}

func loginSourceKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		if addr.Is6() {
			if p, err := addr.Prefix(64); err == nil {
				return "source " + p.String()
			}
		}
		return "source " + addr.String()
	}
	if len(host) > 64 {
		host = host[:64]
	}
	return "source " + host
}

func loginUserKey(user string) string {
	if len(user) > 64 {
		sum := sha256.Sum256([]byte(user))
		return "user sha256:" + hex.EncodeToString(sum[:16])
	}
	return fmt.Sprintf("user %q", user)
}

func (g *LoginGuard) passwordMAC(user, pass string) []byte {
	m := hmac.New(sha256.New, g.macKey[:])
	m.Write([]byte(user))
	m.Write([]byte{0})
	m.Write([]byte(pass))
	return m.Sum(nil)
}

func (g *LoginGuard) sweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < loginSweepInterval {
		return
	}
	g.lastSweep = now
	for key, f := range g.failures {
		if !now.Before(f.until) && now.Sub(f.last) > loginFailureWindow {
			delete(g.failures, key)
		}
	}
	for key, v := range g.verified {
		if !now.Before(v.expires) {
			delete(g.verified, key)
		}
	}
}

func (g *LoginGuard) lockedLocked(key string, now time.Time) time.Duration {
	if f := g.failures[key]; f != nil && now.Before(f.until) {
		return f.until.Sub(now)
	}
	return 0
}

// failLocked records one failed attempt and returns the lockout it started.
func (g *LoginGuard) failLocked(key string, now time.Time) time.Duration {
	f := g.failures[key]
	if f != nil && !now.Before(f.until) && now.Sub(f.last) > loginFailureWindow {
		f = nil
	}
	if f == nil {
		if _, ok := g.failures[key]; !ok && len(g.failures) >= loginMaxEntries {
			g.evictFailureLocked(now)
		}
		f = &loginFailures{}
		g.failures[key] = f
	}
	f.count++
	f.last = now
	if f.count < loginFreeFailures {
		return 0
	}
	lock := loginLockMax
	if shift := f.count - loginFreeFailures; shift < 8 {
		if d := loginLockBase << shift; d < loginLockMax {
			lock = d
		}
	}
	f.until = now.Add(lock)
	return lock
}

// evictFailureLocked drops the entry that has been quiet the longest,
// keeping entries that are still locked out while any other entry exists.
func (g *LoginGuard) evictFailureLocked(now time.Time) {
	var victim string
	var victimLocked bool
	var victimLast time.Time
	for key, f := range g.failures {
		locked := now.Before(f.until)
		if victim == "" || (victimLocked && !locked) || (victimLocked == locked && f.last.Before(victimLast)) {
			victim, victimLocked, victimLast = key, locked, f.last
		}
	}
	delete(g.failures, victim)
}

func (g *LoginGuard) rememberLocked(pair string, mac []byte, now time.Time) {
	if _, ok := g.verified[pair]; !ok && len(g.verified) >= loginVerifiedMax {
		var victim string
		var oldest time.Time
		for key, v := range g.verified {
			if victim == "" || v.expires.Before(oldest) {
				victim, oldest = key, v.expires
			}
		}
		delete(g.verified, victim)
	}
	g.verified[pair] = &verifiedLogin{mac: mac, expires: now.Add(loginVerifiedTTL)}
}

// admitLocked applies the lockouts and the verified-login cache. A source and
// user that logged in together recently are not held back by a lockout of the
// user name caused from elsewhere.
func (g *LoginGuard) admitLocked(src, usr, pair string, mac []byte, now time.Time) (LoginResult, bool) {
	g.sweepLocked(now)
	if d := g.lockedLocked(src, now); d > 0 {
		return LoginResult{Outcome: LoginThrottled, RetryAfter: d}, true
	}
	v := g.verified[pair]
	if v != nil && !now.Before(v.expires) {
		delete(g.verified, pair)
		v = nil
	}
	if v != nil {
		if v.mac != nil && hmac.Equal(v.mac, mac) {
			v.expires = now.Add(loginVerifiedTTL)
			return LoginResult{Outcome: LoginLocal}, true
		}
		return LoginResult{}, false
	}
	if d := g.lockedLocked(usr, now); d > 0 {
		return LoginResult{Outcome: LoginThrottled, RetryAfter: d}, true
	}
	return LoginResult{}, false
}

func (g *LoginGuard) acquire(ctx context.Context, key string) bool {
	g.mu.Lock()
	slot := g.slots[key]
	if slot == nil {
		slot = &loginSlot{ch: make(chan struct{}, 1)}
		g.slots[key] = slot
	}
	slot.refs++
	g.mu.Unlock()
	select {
	case slot.ch <- struct{}{}:
		return true
	case <-ctx.Done():
		g.mu.Lock()
		slot.refs--
		if slot.refs == 0 {
			delete(g.slots, key)
		}
		g.mu.Unlock()
		return false
	}
}

func (g *LoginGuard) release(key string) {
	g.mu.Lock()
	slot := g.slots[key]
	<-slot.ch
	slot.refs--
	if slot.refs == 0 {
		delete(g.slots, key)
	}
	g.mu.Unlock()
}

func (g *LoginGuard) verifyLocal(user, pass string) bool {
	if stored, ok := g.users[user]; ok {
		return verifyStoredPassword(stored, pass)
	}
	if len(g.users) == 0 {
		return false
	}
	// Spend the same work as for a known user so timing does not reveal
	// which user names exist.
	g.dummyOnce.Do(func() {
		cost := 0
		for _, stored := range g.users {
			if c, err := bcrypt.Cost([]byte(stored)); err == nil && isBcryptHash(stored) && c > cost {
				cost = c
			}
		}
		if cost == 0 {
			return
		}
		var secret [16]byte
		_, _ = rand.Read(secret[:])
		if hash, err := bcrypt.GenerateFromPassword(secret[:], cost); err == nil {
			g.dummy = string(hash)
		}
	})
	verifyStoredPassword(g.dummy, pass)
	return false
}

// Password checks a user name and password presented from remoteAddr against
// the users file and, when that does not match, against external, which is
// nil when no external authentication is configured. Checks for one source
// and for one user name run one at a time, so parallel guesses cannot outrun
// the failure counters.
func (g *LoginGuard) Password(ctx context.Context, remoteAddr, user, pass string, external func() bool) LoginResult {
	src, usr := loginSourceKey(remoteAddr), loginUserKey(user)
	pair := src + " " + usr
	mac := g.passwordMAC(user, pass)

	g.mu.Lock()
	res, done := g.admitLocked(src, usr, pair, mac, g.now())
	g.mu.Unlock()
	if done {
		return res
	}
	if !g.acquire(ctx, src) {
		return LoginResult{}
	}
	defer g.release(src)
	if !g.acquire(ctx, usr) {
		return LoginResult{}
	}
	defer g.release(usr)
	g.mu.Lock()
	res, done = g.admitLocked(src, usr, pair, mac, g.now())
	g.mu.Unlock()
	if done {
		return res
	}

	outcome := LoginRejected
	if g.verifyLocal(user, pass) {
		outcome = LoginLocal
	} else if external != nil && external() {
		outcome = LoginExternal
	}

	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if outcome == LoginRejected {
		srcLock := g.failLocked(src, now)
		usrLock := g.failLocked(usr, now)
		return LoginResult{Lockout: describeLockout(src, srcLock, usr, usrLock)}
	}
	delete(g.failures, src)
	delete(g.failures, usr)
	if outcome == LoginLocal {
		g.rememberLocked(pair, mac, now)
	} else {
		g.rememberLocked(pair, nil, now)
	}
	return LoginResult{Outcome: outcome}
}

// Blocked reports how long remoteAddr is locked out.
func (g *LoginGuard) Blocked(remoteAddr string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.sweepLocked(now)
	return g.lockedLocked(loginSourceKey(remoteAddr), now)
}

// Failed records a failed login from remoteAddr that carried no user name,
// such as a rejected bearer token.
func (g *LoginGuard) Failed(remoteAddr string) LoginResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	src := loginSourceKey(remoteAddr)
	return LoginResult{Lockout: describeLockout(src, g.failLocked(src, g.now()), "", 0)}
}

func describeLockout(src string, srcLock time.Duration, usr string, usrLock time.Duration) string {
	var parts []string
	if srcLock > 0 {
		parts = append(parts, fmt.Sprintf("%s locked out for %s", src, srcLock))
	}
	if usrLock > 0 {
		parts = append(parts, fmt.Sprintf("%s locked out for %s", usr, usrLock))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ") + " after repeated failed logins"
}

// AuditUser returns a client-supplied user name in a form that is safe to
// record in the audit log.
func AuditUser(user string) string {
	if user == "" {
		return "unknown"
	}
	if len(user) > 64 {
		user = user[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, user)
}

// RetryAfterSeconds renders a lockout as a Retry-After header value.
func RetryAfterSeconds(d time.Duration) string {
	sec := int((d + time.Second - 1) / time.Second)
	if sec < 1 {
		sec = 1
	}
	return fmt.Sprintf("%d", sec)
}
