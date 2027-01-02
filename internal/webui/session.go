package webui

import (
	"net/http"
	"time"
)

const (
	sessionCookieName = "arca_web_session"

	sessionIdleTimeout   = 30 * time.Minute
	sessionMaxLifetime   = 8 * time.Hour
	sessionMaxTotal      = 1024
	sessionMaxPerUser    = 16
	sessionSweepInterval = time.Minute
)

type webSession struct {
	ID       string
	User     string
	CSRF     string
	Created  time.Time
	LastSeen time.Time
	Locked   bool
}

func sessionExpired(sess *webSession, now time.Time) bool {
	return now.Sub(sess.LastSeen) >= sessionIdleTimeout || now.Sub(sess.Created) >= sessionMaxLifetime
}

// storesSession reports whether a request without a live session starts one.
// Only pages and GET /api/session hand out a CSRF token, so every other
// request is served with a session that is not kept.
func storesSession(r *http.Request) bool {
	return r.Method == http.MethodGet && (!isAPI(r) || r.URL.Path == "/api/session")
}

// session returns the caller's live session, or a new one. The second result
// is true when a new session was stored and its cookie must be sent.
func (s *Server) session(r *http.Request, user string) (*webSession, bool) {
	now := s.now()
	s.mu.Lock()
	dropped := s.sweepLocked(now, false)
	if c, err := r.Cookie(sessionCookieName); err == nil {
		sess := s.sessions[c.Value]
		if sess != nil && sessionExpired(sess, now) {
			delete(s.sessions, sess.ID)
			dropped = append(dropped, sess)
			sess = nil
		}
		if sess != nil && sess.User == user {
			sess.LastSeen = now
			s.mu.Unlock()
			s.releaseLocks(dropped)
			return sess, false
		}
	}
	sess := &webSession{ID: randomToken(), User: user, CSRF: randomToken(), Created: now, LastSeen: now}
	store := storesSession(r)
	if store {
		dropped = append(dropped, s.makeRoomLocked(user)...)
		s.sessions[sess.ID] = sess
	}
	s.mu.Unlock()
	s.releaseLocks(dropped)
	return sess, store
}

// sweepLocked removes expired sessions and returns them.
func (s *Server) sweepLocked(now time.Time, force bool) []*webSession {
	if !force && now.Sub(s.lastSweep) < sessionSweepInterval {
		// The caller's own session is checked on every request.
		return nil
	}
	s.lastSweep = now
	var dropped []*webSession
	for id, sess := range s.sessions {
		if sessionExpired(sess, now) {
			delete(s.sessions, id)
			dropped = append(dropped, sess)
		}
	}
	return dropped
}

// makeRoomLocked evicts the least recently used session of user and of the
// whole table when a limit is reached, and returns the evicted sessions.
func (s *Server) makeRoomLocked(user string) []*webSession {
	var dropped []*webSession
	var oldest, oldestOfUser *webSession
	ofUser := 0
	for _, sess := range s.sessions {
		if oldest == nil || sess.LastSeen.Before(oldest.LastSeen) {
			oldest = sess
		}
		if sess.User != user {
			continue
		}
		ofUser++
		if oldestOfUser == nil || sess.LastSeen.Before(oldestOfUser.LastSeen) {
			oldestOfUser = sess
		}
	}
	if ofUser >= sessionMaxPerUser {
		delete(s.sessions, oldestOfUser.ID)
		dropped = append(dropped, oldestOfUser)
		if oldest == oldestOfUser {
			return dropped
		}
	}
	if len(s.sessions) >= sessionMaxTotal {
		delete(s.sessions, oldest.ID)
		dropped = append(dropped, oldest)
	}
	return dropped
}

// releaseLocks gives back the configuration lock of sessions that ended
// without logging out.
func (s *Server) releaseLocks(dropped []*webSession) {
	for _, sess := range dropped {
		if sess.Locked {
			_ = s.engine.WebUnlock(ownerFor(sess), sess.User)
		}
	}
}

func (s *Server) dropSession(sess *webSession) {
	s.mu.Lock()
	delete(s.sessions, sess.ID)
	s.mu.Unlock()
	_ = s.engine.WebUnlock(ownerFor(sess), sess.User)
}

func (s *Server) setSessionLocked(sess *webSession, locked bool) {
	s.mu.Lock()
	sess.Locked = locked
	s.mu.Unlock()
}

func (s *Server) sweepSessions() {
	s.mu.Lock()
	dropped := s.sweepLocked(s.now(), true)
	s.mu.Unlock()
	s.releaseLocks(dropped)
}

func (s *Server) sweepLoop() {
	t := time.NewTicker(sessionSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			s.sweepSessions()
		}
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sess *webSession) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionMaxLifetime / time.Second),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}
