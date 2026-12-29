package web

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "oat_session"
	sessionTTL        = 7 * 24 * time.Hour
	pbkdf2Iterations  = 210000
	pbkdf2KeyLen      = 32
	usersVersion      = 1
)

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

type userRecord struct {
	Username     string `json:"username"`
	Role         string `json:"role"` // "admin" or "user"
	PasswordHash string `json:"passwordHash"`
	TokenVersion int64  `json:"tokenVersion"`
	CreatedAt    int64  `json:"createdAt"`
	UpdatedAt    int64  `json:"updatedAt"`
}

type publicUser struct {
	Username     string `json:"username"`
	Role         string `json:"role"`
	TokenVersion int64  `json:"tokenVersion"`
	CreatedAt    int64  `json:"createdAt"`
	UpdatedAt    int64  `json:"updatedAt"`
}

type userFile struct {
	Version int          `json:"version"`
	Users   []userRecord `json:"users"`
}

type sessionPayload struct {
	User string `json:"u"`
	Role string `json:"r"`
	Ver  int64  `json:"v"`
	Exp  int64  `json:"exp"`
}

type authStore struct {
	mu         sync.RWMutex
	path       string
	sessionKey []byte
	users      map[string]userRecord
}

func validateUsername(name string) error {
	if !validUsernameRe.MatchString(name) {
		return errors.New("username must be 1-32 chars (letters, digits, . _ -)")
	}
	return nil
}

func validateRole(role string) error {
	if role != "admin" && role != "user" {
		return errors.New("role must be admin or user")
	}
	return nil
}

func validatePassword(pw string) error {
	if len(pw) < 4 || len(pw) > 128 {
		return errors.New("password must be 4-128 characters")
	}
	return nil
}

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

func parsePasswordHash(encoded string) (int, []byte, []byte, bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return 0, nil, nil, false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < 10000 || iters > 2000000 {
		return 0, nil, nil, false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return 0, nil, nil, false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) != pbkdf2KeyLen {
		return 0, nil, nil, false
	}
	return iters, salt, want, true
}

func verifyPassword(pw, encoded string) bool {
	iters, salt, want, ok := parsePasswordHash(encoded)
	if !ok {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iters, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func loadOrCreateSessionKey(stateDir string) ([]byte, error) {
	if stateDir == "" {
		k := make([]byte, 32)
		_, err := rand.Read(k)
		return k, err
	}
	keyPath := filepath.Join(stateDir, "session.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		if key, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := storePrivate(stateDir, "session.key", []byte(hex.EncodeToString(key)+"\n")); err != nil {
		return nil, err
	}
	return key, nil
}

func newAuthStore(usersPath, stateDir string) (*authStore, error) {
	users, err := readUsers(usersPath)
	if err != nil {
		return nil, err
	}
	key, err := loadOrCreateSessionKey(stateDir)
	if err != nil {
		return nil, err
	}
	return &authStore{path: usersPath, sessionKey: key, users: users}, nil
}

func ValidateUsersFile(path string) error {
	_, err := readUsers(path)
	return err
}

func readUsers(path string) (map[string]userRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var uf userFile
	if err := json.Unmarshal(raw, &uf); err != nil {
		return nil, fmt.Errorf("invalid users file: %w", err)
	}
	if uf.Version != usersVersion {
		return nil, fmt.Errorf("unsupported users file version %d", uf.Version)
	}
	users := make(map[string]userRecord, len(uf.Users))
	hasAdmin := false
	for _, u := range uf.Users {
		if validateUsername(u.Username) != nil || validateRole(u.Role) != nil || u.TokenVersion < 1 {
			return nil, errors.New("invalid user record")
		}
		if _, _, _, ok := parsePasswordHash(u.PasswordHash); !ok {
			return nil, fmt.Errorf("invalid password hash for %q", u.Username)
		}
		if _, exists := users[u.Username]; exists {
			return nil, fmt.Errorf("duplicate user %q", u.Username)
		}
		users[u.Username] = u
		hasAdmin = hasAdmin || u.Role == "admin"
	}
	if !hasAdmin {
		return nil, errors.New("users file must contain an admin")
	}
	return users, nil
}

func (s *authStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	list := make([]userRecord, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Role != list[j].Role {
			return list[i].Role == "admin"
		}
		return list[i].Username < list[j].Username
	})
	raw, err := json.MarshalIndent(userFile{Version: usersVersion, Users: list}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.CreateTemp(dir, ".users-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *authStore) adminCountLocked() int {
	n := 0
	for _, u := range s.users {
		if u.Role == "admin" {
			n++
		}
	}
	return n
}

func (s *authStore) authenticate(username, password string) (userRecord, bool) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return userRecord{}, false
	}
	s.mu.RLock()
	u, ok := s.users[username]
	s.mu.RUnlock()
	if !ok {
		// Run dummy PBKDF2 to reduce timing difference on unknown usernames
		_, _ = pbkdf2.Key(sha256.New, password, []byte("oat-monitor-dummy"), pbkdf2Iterations, pbkdf2KeyLen)
		return userRecord{}, false
	}
	if !verifyPassword(password, u.PasswordHash) {
		return userRecord{}, false
	}
	return u, true
}

func (s *authStore) signSession(u userRecord) (string, error) {
	p := sessionPayload{
		User: u.Username,
		Role: u.Role,
		Ver:  u.TokenVersion,
		Exp:  time.Now().Add(sessionTTL).Unix(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.sessionKey)
	_, _ = mac.Write([]byte(payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payloadB64 + "." + sigB64, nil
}

func (s *authStore) verifySession(token string) (userRecord, bool) {
	payloadB64, sigB64, ok := strings.Cut(token, ".")
	if !ok || payloadB64 == "" || sigB64 == "" {
		return userRecord{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != sha256.Size {
		return userRecord{}, false
	}
	mac := hmac.New(sha256.New, s.sessionKey)
	_, _ = mac.Write([]byte(payloadB64))
	if subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return userRecord{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return userRecord{}, false
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return userRecord{}, false
	}
	if p.User == "" || p.Exp <= time.Now().Unix() {
		return userRecord{}, false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	u, exists := s.users[p.User]
	if !exists || u.TokenVersion != p.Ver || u.Role != p.Role {
		return userRecord{}, false
	}
	return u, true
}

func (s *authStore) csrfToken(cookieVal string) string {
	mac := hmac.New(sha256.New, s.sessionKey)
	_, _ = mac.Write([]byte("csrf:" + cookieVal))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func (s *authStore) verifyCSRF(r *http.Request, formToken string) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" || formToken == "" {
		return false
	}
	want := s.csrfToken(c.Value)
	return subtle.ConstantTimeCompare([]byte(formToken), []byte(want)) == 1
}

func (s *authStore) setCookie(w http.ResponseWriter, u userRecord) error {
	tok, err := s.signSession(u)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *authStore) listUsers() []publicUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]publicUser, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, publicUser{
			Username:     u.Username,
			Role:         u.Role,
			TokenVersion: u.TokenVersion,
			CreatedAt:    u.CreatedAt,
			UpdatedAt:    u.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role == "admin"
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func (s *authStore) createUser(username, password, role string) (publicUser, error) {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return publicUser{}, err
	}
	if err := validateRole(role); err != nil {
		return publicUser{}, err
	}
	if err := validatePassword(password); err != nil {
		return publicUser{}, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return publicUser{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[username]; exists {
		return publicUser{}, errors.New("username already exists")
	}
	now := time.Now().Unix()
	rec := userRecord{
		Username:     username,
		Role:         role,
		PasswordHash: hash,
		TokenVersion: 1,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.users[username] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.users, username)
		return publicUser{}, err
	}
	return publicUser{Username: rec.Username, Role: rec.Role, TokenVersion: rec.TokenVersion, CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt}, nil
}

func (s *authStore) upsertUser(username, password, role string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validateRole(role); err != nil {
		return err
	}
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	if cur, exists := s.users[username]; exists {
		if cur.Role == "admin" && role != "admin" && s.adminCountLocked() <= 1 {
			return errors.New("cannot demote the last admin")
		}
		cur.Role = role
		cur.PasswordHash = hash
		cur.TokenVersion++
		cur.UpdatedAt = now
		s.users[username] = cur
	} else {
		s.users[username] = userRecord{
			Username:     username,
			Role:         role,
			PasswordHash: hash,
			TokenVersion: 1,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
	}
	return s.saveLocked()
}

func (s *authStore) updateUser(username, newPassword, newRole string) (userRecord, error) {
	username = strings.TrimSpace(username)
	if newPassword != "" {
		if err := validatePassword(newPassword); err != nil {
			return userRecord{}, err
		}
	}
	if newRole != "" {
		if err := validateRole(newRole); err != nil {
			return userRecord{}, err
		}
	}
	if newPassword == "" && newRole == "" {
		return userRecord{}, errors.New("nothing to update")
	}

	var hash string
	if newPassword != "" {
		var err error
		hash, err = hashPassword(newPassword)
		if err != nil {
			return userRecord{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.users[username]
	if !exists {
		return userRecord{}, errors.New("user not found")
	}
	orig := cur
	if newRole != "" && newRole != cur.Role {
		if cur.Role == "admin" && newRole != "admin" && s.adminCountLocked() <= 1 {
			return userRecord{}, errors.New("cannot demote the last admin")
		}
		cur.Role = newRole
		cur.TokenVersion++
	}
	if hash != "" {
		cur.PasswordHash = hash
		cur.TokenVersion++
	}
	cur.UpdatedAt = time.Now().Unix()
	s.users[username] = cur
	if err := s.saveLocked(); err != nil {
		s.users[username] = orig
		return userRecord{}, err
	}
	return cur, nil
}

func (s *authStore) changeOwnPassword(username, currentPw, newPw string) (userRecord, error) {
	if err := validatePassword(newPw); err != nil {
		return userRecord{}, err
	}
	s.mu.RLock()
	cur, exists := s.users[username]
	s.mu.RUnlock()
	if !exists || !verifyPassword(currentPw, cur.PasswordHash) {
		return userRecord{}, errors.New("current password is incorrect")
	}
	return s.updateUser(username, newPw, "")
}

func (s *authStore) revokeUser(username string) (userRecord, error) {
	username = strings.TrimSpace(username)
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.users[username]
	if !exists {
		return userRecord{}, errors.New("user not found")
	}
	orig := cur
	cur.TokenVersion++
	cur.UpdatedAt = time.Now().Unix()
	s.users[username] = cur
	if err := s.saveLocked(); err != nil {
		s.users[username] = orig
		return userRecord{}, err
	}
	return cur, nil
}

func (s *authStore) deleteUser(actor, username string) error {
	username = strings.TrimSpace(username)
	if username == actor {
		return errors.New("cannot delete your own account")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.users[username]
	if !exists {
		return errors.New("user not found")
	}
	if cur.Role == "admin" && s.adminCountLocked() <= 1 {
		return errors.New("cannot delete the last admin")
	}
	delete(s.users, username)
	if err := s.saveLocked(); err != nil {
		s.users[username] = cur
		return err
	}
	return nil
}
