// SPDX-License-Identifier: AGPL-3.0-only
// Package auth implements DuckDuck's CP-03 authentication, Argon2id password
// hashing, opaque SHA-256 session tokens, rotating refresh tokens with reuse
// detection (ADR-009, ADR-038, QA-08), and 5-minute single-use bound re-auth
// tokens (F-805).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2id parameters per ADR-009 / M-03 §3.2 (time=2, memory=19 MiB, threads=1, keyLen=32).
	ArgonTime    uint32 = 2
	ArgonMemory  uint32 = 19 * 1024 // 19456 KiB
	ArgonThreads uint8  = 1
	ArgonKeyLen  uint32 = 32
	ArgonSaltLen        = 16

	SessionCookieName = "ddk_session"
	RefreshCookieName = "ddk_refresh"

	DefaultAccessTTL  = 15 * time.Minute
	DefaultRefreshTTL = 14 * 24 * time.Hour
	DefaultReauthTTL  = 5 * time.Minute
	MaxAuthCacheTTL   = 30 * time.Second // <= 60s global revocation bound (QA-08)
)

var (
	ErrInvalidCredentials  = errors.New("auth: invalid email or password")
	ErrEmailExists         = errors.New("auth: email already registered")
	ErrWeakPassword        = errors.New("auth: password must be at least 8 characters")
	ErrSessionInvalid      = errors.New("auth: session missing, expired, or revoked")
	ErrRefreshTokenInvalid = errors.New("auth: refresh token invalid or expired")
	ErrRefreshTokenReused  = errors.New("auth: refresh token reuse detected; session family revoked")
	ErrReauthTokenInvalid  = errors.New("auth: re-authentication token missing, expired, mismatched, or already used")
	ErrAccountSuspended    = errors.New("auth: account is suspended")
)

// Account represents a DuckDuck user account (E-01 / E-02).
type Account struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"password_hash"`
	IsInstAdmin  bool      `json:"is_inst_admin"`
	Status       string    `json:"status"` // "active" | "suspended"
	CreatedAt    time.Time `json:"created_at"`
}

// PublicAccount is a sanitized user DTO never containing password hashes.
type PublicAccount struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	IsInstAdmin bool   `json:"is_inst_admin"`
}

// Public converts Account to a safe public view.
func (a *Account) Public() PublicAccount {
	return PublicAccount{
		ID:          a.ID,
		Email:       a.Email,
		DisplayName: a.DisplayName,
		IsInstAdmin: a.IsInstAdmin,
	}
}

// BoundChange binds a 5-minute single-use reauth token to a specific privileged change (F-805).
type BoundChange struct {
	Kind         string `json:"kind,omitempty"`
	TargetID     string `json:"target_id,omitempty"`
	ParamsDigest string `json:"params_digest,omitempty"`
}

// SessionTokens contains newly minted opaque tokens returned on sign-in or rotation.
type SessionTokens struct {
	SessionID    string    `json:"session_id"`
	AccountID    string    `json:"account_id"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	AccessExp    time.Time `json:"access_exp"`
	RefreshExp   time.Time `json:"refresh_exp"`
}

// Principal is the verified identity attached to an authenticated request.
type Principal struct {
	AccountID   string
	SessionID   string
	Email       string
	DisplayName string
	IsInstAdmin bool
}

// SessionRecord stores an active or revoked opaque session (SHA-256 hashed token only).
type SessionRecord struct {
	ID              string    `json:"id"`
	AccountID       string    `json:"account_id"`
	FamilyID        string    `json:"family_id"`
	AccessTokenHash string    `json:"access_token_hash"` // hex SHA-256 of raw 32-byte token
	DeviceLabel     string    `json:"device_label,omitempty"`
	ExpiresAt       time.Time `json:"expires_at"`
	CreatedAt       time.Time `json:"created_at"`
	Revoked         bool      `json:"revoked"`
}

// RefreshRecord stores a rotating refresh token hash and its family lineage (ADR-009).
type RefreshRecord struct {
	TokenHash string    `json:"token_hash"` // hex SHA-256 of raw 32-byte refresh token
	FamilyID  string    `json:"family_id"`
	SessionID string    `json:"session_id"`
	AccountID string    `json:"account_id"`
	Used      bool      `json:"used"`
	UsedAt    time.Time `json:"used_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
}

type reauthRecord struct {
	TokenHash string      `json:"token_hash"` // hex SHA-256
	AccountID string      `json:"account_id"`
	SessionID string      `json:"session_id"`
	Bound     BoundChange `json:"bound"`
	HasBound  bool        `json:"has_bound"`
	ExpiresAt time.Time   `json:"expires_at"`
	Used      bool        `json:"used"`
	UsedAt    time.Time   `json:"used_at,omitempty"`
}

type cachedSession struct {
	principal Principal
	cachedAt  time.Time
	sessionExp time.Time
}

// Config configures the CP-03 auth Service.
type Config struct {
	AccessTTL  time.Duration
	RefreshTTL time.Duration
	ReauthTTL  time.Duration
	CacheTTL   time.Duration
	Clock      func() time.Time
}

// Service implements CP-03 account management, Argon2id verification,
// opaque session management, rotating refresh tokens, and 5-minute re-auth tokens.
type Service struct {
	accessTTL  time.Duration
	refreshTTL time.Duration
	reauthTTL  time.Duration
	cacheTTL   time.Duration
	clock      func() time.Time
	dummyHash  string

	mu            sync.RWMutex
	accountsByID  map[string]*Account
	accountByMail map[string]string // lower(email) -> accountID
	sessionsByID  map[string]*SessionRecord
	sessionByHash map[string]string // accessTokenHash -> sessionID
	refreshByHash map[string]*RefreshRecord
	reauthByHash  map[string]*reauthRecord
	cache         map[string]cachedSession // accessTokenHash -> cached Principal
}

// NewService creates a CP-03 auth Service.
func NewService(cfg Config) (*Service, error) {
	accessTTL := cfg.AccessTTL
	if accessTTL <= 0 {
		accessTTL = DefaultAccessTTL
	}
	refreshTTL := cfg.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = DefaultRefreshTTL
	}
	reauthTTL := cfg.ReauthTTL
	if reauthTTL <= 0 {
		reauthTTL = DefaultReauthTTL
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 || cacheTTL > MaxAuthCacheTTL {
		cacheTTL = MaxAuthCacheTTL
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	// Precompute a valid Argon2id dummy hash used on unknown email lookups (constant-time defense).
	dummyHash, err := HashPassword("duckduck-constant-time-dummy-password")
	if err != nil {
		return nil, err
	}

	return &Service{
		accessTTL:     accessTTL,
		refreshTTL:    refreshTTL,
		reauthTTL:     reauthTTL,
		cacheTTL:      cacheTTL,
		clock:         clk,
		dummyHash:     dummyHash,
		accountsByID:  make(map[string]*Account),
		accountByMail: make(map[string]string),
		sessionsByID:  make(map[string]*SessionRecord),
		sessionByHash: make(map[string]string),
		refreshByHash: make(map[string]*RefreshRecord),
		reauthByHash:  make(map[string]*reauthRecord),
		cache:         make(map[string]cachedSession),
	}, nil
}

// HashPassword hashes password with Argon2id (time=2, memory=19*1024, threads=1, keyLen=32).
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", ErrWeakPassword
	}
	salt := make([]byte, ArgonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("auth: generate salt: %w", err)
	}
	dk := argon2.IDKey([]byte(password), salt, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		ArgonMemory,
		ArgonTime,
		ArgonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies password against a PHC-encoded Argon2id hash using subtle.ConstantTimeCompare.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, t uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false
		}
		switch pair[0] {
		case "m":
			mem = uint32(v)
		case "t":
			t = uint32(v)
		case "p":
			threads = uint8(v)
		}
	}
	// Enforce lower bounds (M-03 §3.2).
	if mem < ArgonMemory || t < ArgonTime || threads < 1 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// CreateAccount registers a new account with an Argon2id hashed password.
func (s *Service) CreateAccount(email, password, displayName string, isInstAdmin bool) (*Account, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || !strings.Contains(normEmail, "@") {
		return nil, ErrInvalidCredentials
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = strings.SplitN(normEmail, "@", 2)[0]
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	acct := &Account{
		ID:           newID("acct"),
		Email:        normEmail,
		DisplayName:  strings.TrimSpace(displayName),
		PasswordHash: hash,
		IsInstAdmin:  isInstAdmin,
		Status:       "active",
		CreatedAt:    s.clock().UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.accountByMail[normEmail]; exists {
		return nil, ErrEmailExists
	}
	s.accountsByID[acct.ID] = acct
	s.accountByMail[normEmail] = acct.ID
	cp := *acct
	return &cp, nil
}

// GetAccount returns an account by ID.
func (s *Service) GetAccount(accountID string) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accountsByID[accountID]
	if !ok {
		return nil, false
	}
	cp := *a
	return &cp, true
}

// AccountCount returns total registered accounts.
func (s *Service) AccountCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.accountsByID)
}

// SignIn authenticates email + password with constant-time Argon2id work (even on unknown email)
// and issues opaque 32-byte access and refresh tokens stored only as SHA-256 hashes.
func (s *Service) SignIn(email, password, deviceLabel string) (*Account, SessionTokens, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))

	s.mu.RLock()
	acctID, exists := s.accountByMail[normEmail]
	var acct *Account
	if exists {
		a := s.accountsByID[acctID]
		if a != nil {
			cp := *a
			acct = &cp
		}
	}
	s.mu.RUnlock()

	if acct == nil {
		// Perform identical Argon2id work to prevent email enumeration timing side-channels (TC-801-4).
		_ = VerifyPassword(password, s.dummyHash)
		return nil, SessionTokens{}, ErrInvalidCredentials
	}
	if !VerifyPassword(password, acct.PasswordHash) {
		return nil, SessionTokens{}, ErrInvalidCredentials
	}
	if acct.Status != "active" {
		return nil, SessionTokens{}, ErrAccountSuspended
	}

	tokens, err := s.CreateSession(acct.ID, deviceLabel)
	if err != nil {
		return nil, SessionTokens{}, err
	}
	return acct, tokens, nil
}

// CreateSession mints a new session and refresh token family for accountID.
func (s *Service) CreateSession(accountID, deviceLabel string) (SessionTokens, error) {
	rawAccess, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, err
	}
	rawRefresh, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, err
	}

	now := s.clock().UTC()
	sessID := newID("sess")
	familyID := newID("fam")
	accessExp := now.Add(s.accessTTL)
	refreshExp := now.Add(s.refreshTTL)

	accessHash := hashToken(rawAccess)
	refreshHash := hashToken(rawRefresh)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accountsByID[accountID]; !ok {
		return SessionTokens{}, ErrInvalidCredentials
	}
	s.sessionsByID[sessID] = &SessionRecord{
		ID:              sessID,
		AccountID:       accountID,
		FamilyID:        familyID,
		AccessTokenHash: accessHash,
		DeviceLabel:     deviceLabel,
		ExpiresAt:       accessExp,
		CreatedAt:       now,
	}
	s.sessionByHash[accessHash] = sessID
	s.refreshByHash[refreshHash] = &RefreshRecord{
		TokenHash: refreshHash,
		FamilyID:  familyID,
		SessionID: sessID,
		AccountID: accountID,
		ExpiresAt: refreshExp,
	}

	return SessionTokens{
		SessionID:    sessID,
		AccountID:    accountID,
		AccessToken:  rawAccess,
		RefreshToken: rawRefresh,
		AccessExp:    accessExp,
		RefreshExp:   refreshExp,
	}, nil
}

// AuthenticateToken validates an opaque session access token (from ddk_session cookie or Bearer header)
// using a bounded <=30s cache invalidated immediately on revocation (QA-08).
func (s *Service) AuthenticateToken(rawAccessToken string) (Principal, error) {
	raw := strings.TrimSpace(rawAccessToken)
	if raw == "" {
		return Principal{}, ErrSessionInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	s.mu.RLock()
	if c, ok := s.cache[tokHash]; ok && now.Sub(c.cachedAt) < s.cacheTTL && now.Before(c.sessionExp) {
		s.mu.RUnlock()
		return c.principal, nil
	}
	sessID, ok := s.sessionByHash[tokHash]
	if !ok {
		s.mu.RUnlock()
		return Principal{}, ErrSessionInvalid
	}
	sess := s.sessionsByID[sessID]
	if sess == nil || sess.Revoked || !now.Before(sess.ExpiresAt) {
		s.mu.RUnlock()
		return Principal{}, ErrSessionInvalid
	}
	acct := s.accountsByID[sess.AccountID]
	if acct == nil || acct.Status != "active" {
		s.mu.RUnlock()
		return Principal{}, ErrSessionInvalid
	}
	p := Principal{
		AccountID:   acct.ID,
		SessionID:   sess.ID,
		Email:       acct.Email,
		DisplayName: acct.DisplayName,
		IsInstAdmin: acct.IsInstAdmin,
	}
	exp := sess.ExpiresAt
	s.mu.RUnlock()

	s.mu.Lock()
	// Re-check that session was not revoked concurrently while upgrading lock.
	if cur, exists := s.sessionsByID[sessID]; exists && !cur.Revoked && cur.AccessTokenHash == tokHash {
		s.cache[tokHash] = cachedSession{
			principal:  p,
			cachedAt:   now,
			sessionExp: exp,
		}
	}
	s.mu.Unlock()
	return p, nil
}

// RotateRefreshToken rotates a refresh token once and detects stolen refresh token reuse (ADR-009, F-804).
// If an already-used refresh token is presented again, ALL sessions and refresh tokens in the family
// (and for that account) are immediately revoked and ErrRefreshTokenReused is returned.
func (s *Service) RotateRefreshToken(rawRefreshToken string) (SessionTokens, string, error) {
	raw := strings.TrimSpace(rawRefreshToken)
	if raw == "" {
		return SessionTokens{}, "", ErrRefreshTokenInvalid
	}
	refHash := hashToken(raw)
	now := s.clock().UTC()

	rawAccess, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, "", err
	}
	rawNextRefresh, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.refreshByHash[refHash]
	if !ok {
		return SessionTokens{}, "", ErrRefreshTokenInvalid
	}
	if rec.Used {
		// Theft / replay detected! Immediately revoke the entire token family and account sessions (TC-804-4).
		s.revokeFamilyLocked(rec.FamilyID)
		s.revokeAccountSessionsLocked(rec.AccountID)
		return SessionTokens{}, rec.AccountID, ErrRefreshTokenReused
	}
	if rec.Revoked || !now.Before(rec.ExpiresAt) {
		return SessionTokens{}, rec.AccountID, ErrRefreshTokenInvalid
	}
	acct := s.accountsByID[rec.AccountID]
	if acct == nil || acct.Status != "active" {
		return SessionTokens{}, rec.AccountID, ErrAccountSuspended
	}

	// Mark old refresh token as used (keep record for reuse detection until family ends).
	rec.Used = true
	rec.UsedAt = now

	// Invalidate previous access token for this session and issue fresh access + refresh tokens.
	if oldSess, ok := s.sessionsByID[rec.SessionID]; ok {
		delete(s.sessionByHash, oldSess.AccessTokenHash)
		delete(s.cache, oldSess.AccessTokenHash)
		oldSess.Revoked = true
	}

	newSessID := newID("sess")
	newAccessHash := hashToken(rawAccess)
	newRefreshHash := hashToken(rawNextRefresh)
	accessExp := now.Add(s.accessTTL)

	s.sessionsByID[newSessID] = &SessionRecord{
		ID:              newSessID,
		AccountID:       rec.AccountID,
		FamilyID:        rec.FamilyID,
		AccessTokenHash: newAccessHash,
		ExpiresAt:       accessExp,
		CreatedAt:       now,
	}
	s.sessionByHash[newAccessHash] = newSessID
	s.refreshByHash[newRefreshHash] = &RefreshRecord{
		TokenHash: newRefreshHash,
		FamilyID:  rec.FamilyID,
		SessionID: newSessID,
		AccountID: rec.AccountID,
		ExpiresAt: rec.ExpiresAt, // preserve original 14d ceiling
	}

	return SessionTokens{
		SessionID:    newSessID,
		AccountID:    rec.AccountID,
		AccessToken:  rawAccess,
		RefreshToken: rawNextRefresh,
		AccessExp:    accessExp,
		RefreshExp:   rec.ExpiresAt,
	}, rec.AccountID, nil
}

// RevokeSession immediately revokes a single session, its family's refresh tokens, and purges its auth cache entry (QA-08).
func (s *Service) RevokeSession(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessionsByID[sessionID]
	if !ok {
		return
	}
	sess.Revoked = true
	delete(s.sessionByHash, sess.AccessTokenHash)
	delete(s.cache, sess.AccessTokenHash)
	for _, r := range s.refreshByHash {
		if r.SessionID == sessionID || (sess.FamilyID != "" && r.FamilyID == sess.FamilyID) {
			r.Revoked = true
		}
	}
}

// RevokeByRefreshToken revokes the session family associated with rawRefreshToken even when the access token has expired.
func (s *Service) RevokeByRefreshToken(rawRefreshToken string) (string, bool) {
	raw := strings.TrimSpace(rawRefreshToken)
	if raw == "" {
		return "", false
	}
	refHash := hashToken(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.refreshByHash[refHash]
	if !ok || rec == nil {
		return "", false
	}
	s.revokeFamilyLocked(rec.FamilyID)
	return rec.AccountID, true
}

// RevokeAllSessions immediately revokes every session and refresh token for accountID (QA-08).
func (s *Service) RevokeAllSessions(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokeAccountSessionsLocked(accountID)
}

// ChangePassword updates password using Argon2id and immediately revokes all existing sessions (QA-08).
func (s *Service) ChangePassword(accountID, newPassword string) error {
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok {
		return ErrInvalidCredentials
	}
	acct.PasswordHash = hash
	s.revokeAccountSessionsLocked(accountID)
	return nil
}

func (s *Service) revokeFamilyLocked(familyID string) {
	for _, sess := range s.sessionsByID {
		if sess.FamilyID == familyID {
			sess.Revoked = true
			delete(s.sessionByHash, sess.AccessTokenHash)
			delete(s.cache, sess.AccessTokenHash)
		}
	}
	for _, r := range s.refreshByHash {
		if r.FamilyID == familyID {
			r.Revoked = true
		}
	}
}

func (s *Service) revokeAccountSessionsLocked(accountID string) {
	for _, sess := range s.sessionsByID {
		if sess.AccountID == accountID {
			sess.Revoked = true
			delete(s.sessionByHash, sess.AccessTokenHash)
			delete(s.cache, sess.AccessTokenHash)
		}
	}
	for _, r := range s.refreshByHash {
		if r.AccountID == accountID {
			r.Revoked = true
		}
	}
}

// IssueReauthToken verifies password for accountID and issues a 5-minute single-use
// re-authentication token bound to (accountID, sessionID) and optional BoundChange (F-805).
func (s *Service) IssueReauthToken(accountID, sessionID, password string, bound *BoundChange) (string, time.Time, error) {
	s.mu.RLock()
	acct := s.accountsByID[accountID]
	sess := s.sessionsByID[sessionID]
	var pwHash string
	validSess := acct != nil && acct.Status == "active" && sess != nil && !sess.Revoked && sess.AccountID == accountID
	if acct != nil {
		pwHash = acct.PasswordHash
	}
	s.mu.RUnlock()

	if !validSess {
		_ = VerifyPassword(password, s.dummyHash)
		return "", time.Time{}, ErrSessionInvalid
	}
	if !VerifyPassword(password, pwHash) {
		return "", time.Time{}, ErrInvalidCredentials
	}

	raw, err := generateOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.clock().UTC()
	exp := now.Add(s.reauthTTL)
	tokHash := hashToken(raw)

	rec := &reauthRecord{
		TokenHash: tokHash,
		AccountID: accountID,
		SessionID: sessionID,
		ExpiresAt: exp,
	}
	if bound != nil && (bound.Kind != "" || bound.TargetID != "" || bound.ParamsDigest != "") {
		rec.Bound = *bound
		rec.HasBound = true
	}

	s.mu.Lock()
	s.reauthByHash[tokHash] = rec
	s.mu.Unlock()
	return raw, exp, nil
}

// ConsumeReauthToken atomically validates and consumes a single-use 5-minute re-auth token (F-805).
// Rejects expired, already-used, cross-session, or bound-change-mismatched tokens.
func (s *Service) ConsumeReauthToken(accountID, sessionID, rawToken string, expected *BoundChange) error {
	raw := strings.TrimSpace(rawToken)
	if raw == "" {
		return ErrReauthTokenInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.reauthByHash[tokHash]
	if !ok {
		return ErrReauthTokenInvalid
	}
	if rec.Used || !now.Before(rec.ExpiresAt) {
		return ErrReauthTokenInvalid
	}
	if rec.AccountID != accountID || rec.SessionID != sessionID {
		return ErrReauthTokenInvalid
	}
	if rec.HasBound {
		if expected == nil {
			return ErrReauthTokenInvalid
		}
		if rec.Bound.Kind != "" && rec.Bound.Kind != expected.Kind {
			return ErrReauthTokenInvalid
		}
		if rec.Bound.TargetID != "" && rec.Bound.TargetID != expected.TargetID {
			return ErrReauthTokenInvalid
		}
		if rec.Bound.ParamsDigest != "" && rec.Bound.ParamsDigest != expected.ParamsDigest {
			return ErrReauthTokenInvalid
		}
	}

	// Atomically mark consumed so any replay is rejected 100% (TC-805-7).
	rec.Used = true
	rec.UsedAt = now
	return nil
}

// SetSessionCookies writes HttpOnly SameSite=Lax cookies for access & refresh tokens.
func SetSessionCookies(w http.ResponseWriter, tokens SessionTokens, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    tokens.AccessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  tokens.AccessExp,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    tokens.RefreshToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  tokens.RefreshExp,
	})
}

// ClearSessionCookies expires both session and refresh cookies.
func ClearSessionCookies(w http.ResponseWriter, secure bool) {
	for _, name := range []string{SessionCookieName, RefreshCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
		})
	}
}

// ExtractAccessToken extracts the session token from ddk_session cookie or Authorization: Bearer header.
func ExtractAccessToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

// ExtractRefreshToken extracts the refresh token from the ddk_refresh cookie.
func ExtractRefreshToken(r *http.Request) string {
	if c, err := r.Cookie(RefreshCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// Snapshot holds serializable auth accounts, sessions, and refresh tokens for encrypted persistence.
type Snapshot struct {
	Accounts      []*Account       `json:"accounts"`
	Sessions      []*SessionRecord `json:"sessions,omitempty"`
	RefreshTokens []*RefreshRecord `json:"refresh_tokens,omitempty"`
}

// ExportSnapshot returns a deep copy of registered accounts, active/revoked sessions, and refresh tokens.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	accts := make([]*Account, 0, len(s.accountsByID))
	for _, a := range s.accountsByID {
		cp := *a
		accts = append(accts, &cp)
	}
	sessions := make([]*SessionRecord, 0, len(s.sessionsByID))
	for _, sr := range s.sessionsByID {
		cp := *sr
		sessions = append(sessions, &cp)
	}
	refreshes := make([]*RefreshRecord, 0, len(s.refreshByHash))
	for _, rr := range s.refreshByHash {
		cp := *rr
		refreshes = append(refreshes, &cp)
	}
	return Snapshot{
		Accounts:      accts,
		Sessions:      sessions,
		RefreshTokens: refreshes,
	}
}

// ImportSnapshot restores persisted accounts, sessions, and refresh tokens.
func (s *Service) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.cache)
	for _, a := range snap.Accounts {
		if a == nil || a.ID == "" || a.Email == "" {
			continue
		}
		cp := *a
		s.accountsByID[cp.ID] = &cp
		s.accountByMail[strings.ToLower(cp.Email)] = cp.ID
	}
	for _, sr := range snap.Sessions {
		if sr == nil || sr.ID == "" {
			continue
		}
		cp := *sr
		s.sessionsByID[cp.ID] = &cp
		if !cp.Revoked && cp.AccessTokenHash != "" {
			s.sessionByHash[cp.AccessTokenHash] = cp.ID
		}
	}
	for _, rr := range snap.RefreshTokens {
		if rr == nil || rr.TokenHash == "" {
			continue
		}
		cp := *rr
		s.refreshByHash[cp.TokenHash] = &cp
	}
}

func generateOpaqueToken() (string, error) {
	var buf [32]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", fmt.Errorf("auth: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func newID(prefix string) string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%08x-%04x-%04x-%04x-%012x",
		prefix, b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
