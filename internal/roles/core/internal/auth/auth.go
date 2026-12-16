// SPDX-License-Identifier: AGPL-3.0-only
// Package auth implements DuckDuck's CP-03 authentication, Argon2id password
// hashing, common-password denylist (F-801), D-80 72h 1-time invite links,
// RFC 6238 TOTP MFA & recovery codes with 24h cooldown (F-803), opaque SHA-256
// session tokens with rotating refresh tokens and reuse detection (ADR-009,
// ADR-038, QA-08, F-804), and 5-minute single-use bound re-auth tokens (F-805).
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
	"sort"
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

	DefaultAccessTTL      = 15 * time.Minute
	DefaultRefreshTTL     = 14 * 24 * time.Hour
	DefaultReauthTTL      = 5 * time.Minute
	DefaultInviteTTL      = 72 * time.Hour
	DefaultEmailVerifyTTL = 24 * time.Hour
	DefaultAdminResetTTL  = 24 * time.Hour
	RecoveryCooldownTTL   = 24 * time.Hour
	RecoveryCodeCount     = 8
	MaxAuthCacheTTL       = 30 * time.Second // <= 60s global revocation bound (QA-08)

	maxUnknownBackoffEntries = 4096
	maxKnownDevicesPerAcct   = 64
)

var (
	ErrInvalidCredentials      = errors.New("auth: invalid email or password")
	ErrEmailExists             = errors.New("auth: email already registered")
	ErrWeakPassword            = errors.New("auth: password must be at least 8 characters")
	ErrCommonPassword          = errors.New("auth: password is too common or breached")
	ErrSessionInvalid          = errors.New("auth: session missing, expired, or revoked")
	ErrRefreshTokenInvalid     = errors.New("auth: refresh token invalid or expired")
	ErrRefreshTokenReused      = errors.New("auth: refresh token reuse detected; session family revoked")
	ErrReauthTokenInvalid      = errors.New("auth: re-authentication token missing, expired, mismatched, or already used")
	ErrReauthBoundMismatch     = fmt.Errorf("%w: bound change mismatch", ErrReauthTokenInvalid)
	ErrReauthBackoff           = errors.New("auth: too many failed re-authentication attempts; retry later")
	ErrAccountSuspended        = errors.New("auth: account is suspended")
	ErrMFARequired             = errors.New("auth: multi-factor authentication code required")
	ErrInvalidTOTP             = errors.New("auth: invalid or replayed TOTP code")
	ErrInvalidRecoveryCode     = errors.New("auth: invalid or already used recovery code")
	ErrLoginBackoff            = errors.New("auth: too many failed login attempts; retry later")
	ErrInviteInvalid           = errors.New("auth: invite token invalid or already consumed")
	ErrInviteExpired           = errors.New("auth: invite token expired")
	ErrResetTokenInvalid       = errors.New("auth: admin reset token invalid, expired, or already used")
	ErrEmailNotVerified        = errors.New("auth: email address is not verified")
	ErrEmailVerifyTokenInvalid = errors.New("auth: email verification token invalid, expired, or already used")
)

// commonPasswords is a case-insensitive exact-match denylist of top breached/common passwords (F-801 MUST 3, TC-801-1).
var commonPasswords = map[string]struct{}{
	"password":      {},
	"password1":     {},
	"password12":    {},
	"password123":   {},
	"password1234":  {},
	"password!":     {},
	"passw0rd":      {},
	"p@ssw0rd":      {},
	"p@ssword":      {},
	"12345678":      {},
	"123456789":     {},
	"1234567890":    {},
	"01234567":      {},
	"0123456789":    {},
	"987654321":     {},
	"87654321":      {},
	"00000000":      {},
	"11111111":      {},
	"22222222":      {},
	"99999999":      {},
	"12341234":      {},
	"12121212":      {},
	"11223344":      {},
	"qwertyui":      {},
	"qwerty12":      {},
	"qwerty123":     {},
	"qwerty1234":    {},
	"qwertyuiop":    {},
	"asdfghjk":      {},
	"asdfghjkl":     {},
	"zxcvbnm1":      {},
	"abcdefgh":      {},
	"abcdefg1":      {},
	"admin123":      {},
	"admin1234":     {},
	"administrator": {},
	"root1234":      {},
	"welcome1":      {},
	"welcome123":    {},
	"letmein1":      {},
	"letmein123":    {},
	"iloveyou":      {},
	"iloveyou1":     {},
	"sunshine":      {},
	"princess":      {},
	"football":      {},
	"baseball":      {},
	"monkey123":     {},
	"trustno1":      {},
	"changeme":      {},
	"changeme1":     {},
	"duckduck":      {},
	"duckduck1":     {},
	"duckduck123":   {},
}

// recoveryAlphabet omits visually ambiguous characters (0, O, 1, I) for human-readable recovery codes.
const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// Account represents a DuckDuck user account (E-01 / E-02).
type Account struct {
	ID                    string     `json:"id"`
	Email                 string     `json:"email"`
	DisplayName           string     `json:"display_name"`
	PasswordHash          string     `json:"password_hash"`
	IsInstAdmin           bool       `json:"is_inst_admin"`
	Status                string     `json:"status"` // "active" | "suspended"
	CreatedAt             time.Time  `json:"created_at"`
	EmailVerified         bool       `json:"email_verified"`
	Phone                 string     `json:"phone,omitempty"`
	Language              string     `json:"language,omitempty"`
	Timezone              string     `json:"timezone,omitempty"`
	MFAEnabled            bool       `json:"mfa_enabled"`
	TOTPSecret            string     `json:"totp_secret,omitempty"`
	PendingTOTPSecret     string     `json:"pending_totp_secret,omitempty"`
	LastTOTPStep          int64      `json:"last_totp_step,omitempty"`
	RecoveryCodeHashes    []string   `json:"recovery_code_hashes,omitempty"`
	RecoveryCooldownUntil *time.Time `json:"recovery_cooldown_until,omitempty"`
	FailedLoginCount      int        `json:"failed_login_count,omitempty"`
	BackoffUntil          *time.Time `json:"backoff_until,omitempty"`
	FailedReauthCount     int        `json:"failed_reauth_count,omitempty"`
	ReauthBackoffUntil    *time.Time `json:"reauth_backoff_until,omitempty"`
	KnownDevices          []string   `json:"known_devices,omitempty"`
	PreviewAckAt          *time.Time `json:"preview_ack_at,omitempty"`
	MustSetupMFA          bool       `json:"must_setup_mfa,omitempty"`
}

// PublicAccount is a sanitized user DTO never containing password hashes, TOTP secrets, or phone numbers.
type PublicAccount struct {
	ID                    string     `json:"id"`
	Email                 string     `json:"email"`
	DisplayName           string     `json:"display_name"`
	IsInstAdmin           bool       `json:"is_inst_admin"`
	EmailVerified         bool       `json:"email_verified"`
	MFAEnabled            bool       `json:"mfa_enabled"`
	PreviewAckRequired    bool       `json:"preview_ack_required"`
	RecoveryCooldownUntil *time.Time `json:"recovery_cooldown_until,omitempty"`
	Language              string     `json:"language,omitempty"`
	Timezone              string     `json:"timezone,omitempty"`
}

// OwnProfile is the self-service profile DTO for GET /api/v1/account/profile (F-801).
// Includes private profile attributes such as Phone that are never exposed in member lists.
type OwnProfile struct {
	ID                    string     `json:"id"`
	Email                 string     `json:"email"`
	DisplayName           string     `json:"display_name"`
	IsInstAdmin           bool       `json:"is_inst_admin"`
	Phone                 string     `json:"phone,omitempty"`
	Language              string     `json:"language,omitempty"`
	Timezone              string     `json:"timezone,omitempty"`
	MFAEnabled            bool       `json:"mfa_enabled"`
	MustSetupMFA          bool       `json:"must_setup_mfa,omitempty"`
	EmailVerified         bool       `json:"email_verified"`
	PreviewAckAt          *time.Time `json:"preview_ack_at,omitempty"`
	PreviewAckRequired    bool       `json:"preview_ack_required"`
	RecoveryCooldownUntil *time.Time `json:"recovery_cooldown_until,omitempty"`
	RecoveryCodesLeft     int        `json:"recovery_codes_left"`
	CreatedAt             time.Time  `json:"created_at"`
}

// Public converts Account to a safe public view (never includes Phone or secrets).
func (a *Account) Public() PublicAccount {
	return PublicAccount{
		ID:                    a.ID,
		Email:                 a.Email,
		DisplayName:           a.DisplayName,
		IsInstAdmin:           a.IsInstAdmin,
		EmailVerified:         a.EmailVerified,
		MFAEnabled:            a.MFAEnabled,
		PreviewAckRequired:    a.PreviewAckAt == nil,
		RecoveryCooldownUntil: cloneTimePtr(a.RecoveryCooldownUntil),
		Language:              a.Language,
		Timezone:              a.Timezone,
	}
}

// OwnProfile converts Account to the self-service profile DTO (includes Phone, never secrets).
func (a *Account) OwnProfile() OwnProfile {
	return OwnProfile{
		ID:                    a.ID,
		Email:                 a.Email,
		DisplayName:           a.DisplayName,
		IsInstAdmin:           a.IsInstAdmin,
		Phone:                 a.Phone,
		Language:              a.Language,
		Timezone:              a.Timezone,
		MFAEnabled:            a.MFAEnabled,
		MustSetupMFA:          a.MustSetupMFA,
		EmailVerified:         a.EmailVerified,
		PreviewAckAt:          cloneTimePtr(a.PreviewAckAt),
		PreviewAckRequired:    a.PreviewAckAt == nil,
		RecoveryCooldownUntil: cloneTimePtr(a.RecoveryCooldownUntil),
		RecoveryCodesLeft:     len(a.RecoveryCodeHashes),
		CreatedAt:             a.CreatedAt,
	}
}

// InRecoveryCooldown reports whether the account is currently within the 24h recovery-code cooldown (F-803 MUST 7).
func (a *Account) InRecoveryCooldown(now time.Time) bool {
	return a.RecoveryCooldownUntil != nil && now.UTC().Before(*a.RecoveryCooldownUntil)
}

// InstallInvite is a 1-time 72-hour installation invite link record (D-80, F-801).
// Only the SHA-256 hash of the raw invite token is persisted.
type InstallInvite struct {
	ID           string     `json:"id"`
	TokenHash    string     `json:"token_hash,omitempty"`
	InvitedEmail string     `json:"invited_email,omitempty"`
	CreatedBy    string     `json:"created_by"`
	ExpiresAt    time.Time  `json:"expires_at"`
	ConsumedAt   *time.Time `json:"consumed_at,omitempty"`
	ConsumedBy   string     `json:"consumed_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// EmailVerifyToken is a 24-hour single-use email verification token for open signup (F-801).
type EmailVerifyToken struct {
	TokenHash string     `json:"token_hash"`
	AccountID string     `json:"account_id"`
	Email     string     `json:"email"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// AdminResetToken is a 24-hour single-use admin-issued account recovery token (OD-135, F-803).
type AdminResetToken struct {
	TokenHash       string     `json:"token_hash"`
	TargetAccountID string     `json:"target_account_id"`
	IssuedBy        string     `json:"issued_by"`
	ExpiresAt       time.Time  `json:"expires_at"`
	UsedAt          *time.Time `json:"used_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// BoundChange binds a 5-minute single-use reauth token to a specific privileged change (F-805).
type BoundChange struct {
	Kind         string `json:"kind,omitempty"`
	WorkspaceID  string `json:"workspace_id,omitempty"`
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

// SignInMeta reports security-relevant login metadata (F-803).
type SignInMeta struct {
	NewDevice        bool `json:"new_device"`
	UsedRecoveryCode bool `json:"used_recovery_code"`
	FailedAttempts   int  `json:"failed_attempts"`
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
	LastUsedAt      time.Time `json:"last_used_at,omitempty"`
	Revoked         bool      `json:"revoked"`
}

// PublicSession is a sanitized active session DTO never containing token hashes (F-804).
type PublicSession struct {
	ID          string    `json:"id"`
	DeviceLabel string    `json:"device_label,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	IsCurrent   bool      `json:"is_current"`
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
	principal  Principal
	cachedAt   time.Time
	sessionExp time.Time
	lastUsedAt time.Time
}

type unknownBackoffState struct {
	count int
	until time.Time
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
// D-80 invite links, MFA/TOTP & recovery codes, opaque session management,
// rotating refresh tokens, and 5-minute bound re-auth tokens.
type Service struct {
	accessTTL  time.Duration
	refreshTTL time.Duration
	reauthTTL  time.Duration
	cacheTTL   time.Duration
	clock      func() time.Time
	dummyHash  string

	mu                sync.RWMutex
	accountsByID      map[string]*Account
	accountByMail     map[string]string // lower(email) -> accountID
	sessionsByID      map[string]*SessionRecord
	sessionByHash     map[string]string // accessTokenHash -> sessionID
	refreshByHash     map[string]*RefreshRecord
	reauthByHash      map[string]*reauthRecord
	invitesByID       map[string]*InstallInvite
	inviteByHash      map[string]string // tokenHash -> inviteID
	emailVerifyByHash map[string]*EmailVerifyToken
	adminResetByHash  map[string]*AdminResetToken
	unknownBackoff    map[string]*unknownBackoffState // lower(email) -> backoff state
	cache             map[string]cachedSession        // accessTokenHash -> cached Principal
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
		accessTTL:         accessTTL,
		refreshTTL:        refreshTTL,
		reauthTTL:         reauthTTL,
		cacheTTL:          cacheTTL,
		clock:             clk,
		dummyHash:         dummyHash,
		accountsByID:      make(map[string]*Account),
		accountByMail:     make(map[string]string),
		sessionsByID:      make(map[string]*SessionRecord),
		sessionByHash:     make(map[string]string),
		refreshByHash:     make(map[string]*RefreshRecord),
		reauthByHash:      make(map[string]*reauthRecord),
		invitesByID:       make(map[string]*InstallInvite),
		inviteByHash:      make(map[string]string),
		emailVerifyByHash: make(map[string]*EmailVerifyToken),
		adminResetByHash:  make(map[string]*AdminResetToken),
		unknownBackoff:    make(map[string]*unknownBackoffState),
		cache:             make(map[string]cachedSession),
	}, nil
}

// IsCommonPassword reports whether password matches the case-insensitive breached/common password denylist.
func IsCommonPassword(password string) bool {
	_, blocked := commonPasswords[strings.ToLower(password)]
	return blocked
}

// HashPassword hashes password with Argon2id (time=2, memory=19*1024, threads=1, keyLen=32).
// Rejects passwords shorter than 8 characters (ErrWeakPassword) and common/breached passwords (ErrCommonPassword).
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", ErrWeakPassword
	}
	if IsCommonPassword(password) {
		return "", ErrCommonPassword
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

// CreateAccount registers a new account with an Argon2id hashed password (EmailVerified=true).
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
		ID:            newID("acct"),
		Email:         normEmail,
		DisplayName:   strings.TrimSpace(displayName),
		PasswordHash:  hash,
		IsInstAdmin:   isInstAdmin,
		Status:        "active",
		EmailVerified: true,
		CreatedAt:     s.clock().UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.accountByMail[normEmail]; exists {
		return nil, ErrEmailExists
	}
	s.accountsByID[acct.ID] = acct
	s.accountByMail[normEmail] = acct.ID
	return cloneAccount(acct), nil
}

// GetAccount returns an account by ID.
func (s *Service) GetAccount(accountID string) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accountsByID[accountID]
	if !ok {
		return nil, false
	}
	return cloneAccount(a), true
}

// GetAccountByEmail returns an account by email address (case-insensitive).
func (s *Service) GetAccountByEmail(email string) (*Account, bool) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	acctID, ok := s.accountByMail[normEmail]
	if !ok {
		return nil, false
	}
	a, ok := s.accountsByID[acctID]
	if !ok {
		return nil, false
	}
	return cloneAccount(a), true
}

// GetOwnProfile returns the self-service profile DTO for accountID.
func (s *Service) GetOwnProfile(accountID string) (OwnProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accountsByID[accountID]
	if !ok {
		return OwnProfile{}, false
	}
	return a.OwnProfile(), true
}

// IsInRecoveryCooldown reports whether accountID is currently in its 24h recovery-code cooldown window.
func (s *Service) IsInRecoveryCooldown(accountID string) (bool, *time.Time) {
	now := s.clock().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accountsByID[accountID]
	if !ok || a.RecoveryCooldownUntil == nil || !now.Before(*a.RecoveryCooldownUntil) {
		return false, nil
	}
	return true, cloneTimePtr(a.RecoveryCooldownUntil)
}

// AccountCount returns total registered accounts.
func (s *Service) AccountCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.accountsByID)
}

// --- D-80 1-Time 72h Invite Links (F-801 MUST 1, 8) ---

// CreateInvite creates a 1-time 72h installation invite link storing only the SHA-256 hash.
// Returns the invite metadata and the raw token (shown once).
func (s *Service) CreateInvite(createdBy, invitedEmail string) (*InstallInvite, string, error) {
	rawToken, err := generateOpaqueToken()
	if err != nil {
		return nil, "", err
	}
	normEmail := strings.ToLower(strings.TrimSpace(invitedEmail))
	now := s.clock().UTC()
	tokHash := hashToken(rawToken)
	inv := &InstallInvite{
		ID:           newID("inv"),
		TokenHash:    tokHash,
		InvitedEmail: normEmail,
		CreatedBy:    strings.TrimSpace(createdBy),
		ExpiresAt:    now.Add(DefaultInviteTTL),
		CreatedAt:    now,
	}

	s.mu.Lock()
	s.invitesByID[inv.ID] = inv
	s.inviteByHash[tokHash] = inv.ID
	cp := cloneInvite(inv)
	s.mu.Unlock()
	return cp, rawToken, nil
}

// InspectInvite validates an invite token without consuming it.
// Rejects missing or already-consumed tokens with ErrInviteInvalid and expired tokens with ErrInviteExpired.
func (s *Service) InspectInvite(rawToken string) (*InstallInvite, error) {
	raw := strings.TrimSpace(rawToken)
	if raw == "" {
		return nil, ErrInviteInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	s.mu.RLock()
	defer s.mu.RUnlock()
	invID, ok := s.inviteByHash[tokHash]
	if !ok {
		return nil, ErrInviteInvalid
	}
	inv, ok := s.invitesByID[invID]
	if !ok || inv == nil || inv.ConsumedAt != nil {
		return nil, ErrInviteInvalid
	}
	if !now.Before(inv.ExpiresAt) {
		return nil, ErrInviteExpired
	}
	cp := cloneInvite(inv)
	cp.TokenHash = "" // metadata only
	return cp, nil
}

// ListInvites returns invite metadata sorted newest-first without exposing raw tokens or token hashes.
func (s *Service) ListInvites() []*InstallInvite {
	s.mu.RLock()
	out := make([]*InstallInvite, 0, len(s.invitesByID))
	for _, inv := range s.invitesByID {
		cp := cloneInvite(inv)
		cp.TokenHash = ""
		out = append(out, cp)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RevokeInvite deletes an unconsumed invite by ID. Returns true if revoked.
func (s *Service) RevokeInvite(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invitesByID[id]
	if !ok || inv == nil || inv.ConsumedAt != nil {
		return false
	}
	delete(s.invitesByID, id)
	if inv.TokenHash != "" {
		delete(s.inviteByHash, inv.TokenHash)
	}
	return true
}

// ConsumeInviteAndCreateAccount atomically validates & consumes a 1-time 72h invite, creates an
// EmailVerified=true account, and generates 8 one-time recovery codes (returned once, stored as SHA-256 hashes only).
func (s *Service) ConsumeInviteAndCreateAccount(rawToken, email, password, displayName string) (*Account, []string, error) {
	raw := strings.TrimSpace(rawToken)
	if raw == "" {
		return nil, nil, ErrInviteInvalid
	}
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || !strings.Contains(normEmail, "@") {
		return nil, nil, ErrInvalidCredentials
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = strings.SplitN(normEmail, "@", 2)[0]
	}

	tokHash := hashToken(raw)
	now := s.clock().UTC()

	// Fast pre-check before running Argon2id to reject invalid/expired invites without CPU waste.
	s.mu.RLock()
	invID, ok := s.inviteByHash[tokHash]
	var preErr error
	if !ok {
		preErr = ErrInviteInvalid
	} else if inv := s.invitesByID[invID]; inv == nil || inv.ConsumedAt != nil {
		preErr = ErrInviteInvalid
	} else if !now.Before(inv.ExpiresAt) {
		preErr = ErrInviteExpired
	} else if inv.InvitedEmail != "" && inv.InvitedEmail != normEmail {
		preErr = ErrInviteInvalid
	}
	s.mu.RUnlock()
	if preErr != nil {
		return nil, nil, preErr
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, nil, err
	}
	rawCodes, codeHashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now = s.clock().UTC()
	invID, ok = s.inviteByHash[tokHash]
	if !ok {
		return nil, nil, ErrInviteInvalid
	}
	inv := s.invitesByID[invID]
	if inv == nil || inv.ConsumedAt != nil {
		return nil, nil, ErrInviteInvalid
	}
	if !now.Before(inv.ExpiresAt) {
		return nil, nil, ErrInviteExpired
	}
	if inv.InvitedEmail != "" && inv.InvitedEmail != normEmail {
		return nil, nil, ErrInviteInvalid
	}
	if _, exists := s.accountByMail[normEmail]; exists {
		return nil, nil, ErrEmailExists
	}

	acct := &Account{
		ID:                 newID("acct"),
		Email:              normEmail,
		DisplayName:        strings.TrimSpace(displayName),
		PasswordHash:       hash,
		IsInstAdmin:        false,
		Status:             "active",
		EmailVerified:      true,
		RecoveryCodeHashes: codeHashes,
		CreatedAt:          now,
	}
	consumedAt := now
	inv.ConsumedAt = &consumedAt
	inv.ConsumedBy = acct.ID

	s.accountsByID[acct.ID] = acct
	s.accountByMail[normEmail] = acct.ID
	return cloneAccount(acct), rawCodes, nil
}

// DeleteAccountRollback atomically removes an account and un-consumes any invite consumed by it
// when downstream workspace/key provisioning fails during signup (F-801 MUST 5).
func (s *Service) DeleteAccountRollback(accountID string) {
	if accountID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if acct, ok := s.accountsByID[accountID]; ok {
		delete(s.accountByMail, strings.ToLower(acct.Email))
		delete(s.accountsByID, accountID)
	}
	s.revokeAccountSessionsLocked(accountID)
	for id, sess := range s.sessionsByID {
		if sess.AccountID == accountID {
			delete(s.sessionsByID, id)
		}
	}
	for h, rr := range s.refreshByHash {
		if rr.AccountID == accountID {
			delete(s.refreshByHash, h)
		}
	}
	for h, re := range s.reauthByHash {
		if re.AccountID == accountID {
			delete(s.reauthByHash, h)
		}
	}
	for h, ev := range s.emailVerifyByHash {
		if ev.AccountID == accountID {
			delete(s.emailVerifyByHash, h)
		}
	}
	for h, ar := range s.adminResetByHash {
		if ar.TargetAccountID == accountID {
			delete(s.adminResetByHash, h)
		}
	}
	for _, inv := range s.invitesByID {
		if inv.ConsumedBy == accountID {
			inv.ConsumedAt = nil
			inv.ConsumedBy = ""
		}
	}
}

// PruneExpiredInvites removes all invite records whose expiration time has passed (F-821 sweep).
func (s *Service) PruneExpiredInvites(now time.Time) int {
	if now.IsZero() {
		now = s.clock().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for id, inv := range s.invitesByID {
		if !now.Before(inv.ExpiresAt) {
			delete(s.invitesByID, id)
			if inv.TokenHash != "" {
				delete(s.inviteByHash, inv.TokenHash)
			}
			pruned++
		}
	}
	return pruned
}

// --- Open Signup & Email Verification (F-801 MUST 1) ---

// CreatePendingVerificationAccount creates an open-signup account with EmailVerified=false,
// stores a 24h SHA-256 hashed verification token, and returns the verification token and 8 recovery codes once.
func (s *Service) CreatePendingVerificationAccount(email, password, displayName string) (*Account, string, []string, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || !strings.Contains(normEmail, "@") {
		return nil, "", nil, ErrInvalidCredentials
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = strings.SplitN(normEmail, "@", 2)[0]
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, "", nil, err
	}
	rawVerify, err := generateOpaqueToken()
	if err != nil {
		return nil, "", nil, err
	}
	rawCodes, codeHashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, "", nil, err
	}

	now := s.clock().UTC()
	verifyHash := hashToken(rawVerify)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.accountByMail[normEmail]; exists {
		return nil, "", nil, ErrEmailExists
	}

	acct := &Account{
		ID:                 newID("acct"),
		Email:              normEmail,
		DisplayName:        strings.TrimSpace(displayName),
		PasswordHash:       hash,
		IsInstAdmin:        false,
		Status:             "active",
		EmailVerified:      false,
		RecoveryCodeHashes: codeHashes,
		CreatedAt:          now,
	}
	s.accountsByID[acct.ID] = acct
	s.accountByMail[normEmail] = acct.ID
	s.emailVerifyByHash[verifyHash] = &EmailVerifyToken{
		TokenHash: verifyHash,
		AccountID: acct.ID,
		Email:     normEmail,
		ExpiresAt: now.Add(DefaultEmailVerifyTTL),
		CreatedAt: now,
	}
	return cloneAccount(acct), rawVerify, rawCodes, nil
}

// VerifyEmailToken validates and consumes a 24h single-use email verification token.
func (s *Service) VerifyEmailToken(rawToken string) (string, error) {
	raw := strings.TrimSpace(rawToken)
	if raw == "" {
		return "", ErrEmailVerifyTokenInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.emailVerifyByHash[tokHash]
	if !ok || rec == nil || rec.UsedAt != nil || !now.Before(rec.ExpiresAt) {
		return "", ErrEmailVerifyTokenInvalid
	}
	acct, ok := s.accountsByID[rec.AccountID]
	if !ok || acct == nil {
		return "", ErrEmailVerifyTokenInvalid
	}
	usedAt := now
	rec.UsedAt = &usedAt
	acct.EmailVerified = true
	return acct.ID, nil
}

// --- Profile, Email, Password, Preview Ack (F-801, F-803, F-804) ---

// UpdateProfile updates an account's display name, phone, language, and timezone.
func (s *Service) UpdateProfile(accountID, displayName, phone, language, timezone string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return nil, ErrInvalidCredentials
	}
	if name := strings.TrimSpace(displayName); name != "" {
		acct.DisplayName = name
	}
	acct.Phone = strings.TrimSpace(phone)
	acct.Language = strings.TrimSpace(language)
	acct.Timezone = strings.TrimSpace(timezone)
	s.purgeAccountCacheLocked(accountID)
	return cloneAccount(acct), nil
}

// ChangeEmail updates an account's email address after enforcing uniqueness and updates accountByMail.
func (s *Service) ChangeEmail(accountID, newEmail string) (*Account, error) {
	norm := strings.ToLower(strings.TrimSpace(newEmail))
	if norm == "" || !strings.Contains(norm, "@") {
		return nil, ErrInvalidCredentials
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return nil, ErrInvalidCredentials
	}
	if existingID, exists := s.accountByMail[norm]; exists && existingID != accountID {
		return nil, ErrEmailExists
	}
	delete(s.accountByMail, strings.ToLower(acct.Email))
	acct.Email = norm
	s.accountByMail[norm] = acct.ID
	s.purgeAccountCacheLocked(accountID)
	return cloneAccount(acct), nil
}

// VerifyAndChangePassword verifies currentPassword, hashes newPassword with Argon2id (rejecting weak/common),
// and revokes all existing sessions for accountID (F-801 / F-804 / QA-08).
func (s *Service) VerifyAndChangePassword(accountID, currentPassword, newPassword string) error {
	s.mu.RLock()
	acct := s.accountsByID[accountID]
	var pwHash string
	if acct != nil {
		pwHash = acct.PasswordHash
	}
	s.mu.RUnlock()

	if acct == nil {
		_ = VerifyPassword(currentPassword, s.dummyHash)
		return ErrInvalidCredentials
	}
	if !VerifyPassword(currentPassword, pwHash) {
		return ErrInvalidCredentials
	}
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.accountsByID[accountID]
	if !ok || cur == nil {
		return ErrInvalidCredentials
	}
	cur.PasswordHash = newHash
	cur.FailedLoginCount = 0
	cur.BackoffUntil = nil
	s.revokeAccountSessionsLocked(accountID)
	return nil
}

// AcknowledgePreview records the account's preview disclaimer acknowledgement timestamp (F-803 MUST 9 / OD-121).
func (s *Service) AcknowledgePreview(accountID string) error {
	now := s.clock().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return ErrInvalidCredentials
	}
	ack := now
	acct.PreviewAckAt = &ack
	return nil
}

// --- Sign-In & MFA (F-803) ---

// SignIn authenticates email + password with constant-time Argon2id work (even on unknown email)
// and issues opaque 32-byte access and refresh tokens stored only as SHA-256 hashes.
// Returns ErrMFARequired if the account has MFA enabled (use SignInWithMFA instead).
func (s *Service) SignIn(email, password, deviceLabel string) (*Account, SessionTokens, error) {
	acct, tokens, _, err := s.SignInWithMFA(email, password, "", "", deviceLabel)
	return acct, tokens, err
}

// SignInWithMFA authenticates email + password + optional TOTP or single-use recovery code (F-803).
// Enforces progressive backoff (2s, 4s, 8s, 16s, 30s cap after 3 failures; NEVER permanently locks),
// detects new device labels (AC-803-7), and applies 24h cooldown + prior-session revocation on recovery code use (AC-803-5).
func (s *Service) SignInWithMFA(email, password, totpCode, recoveryCode, deviceLabel string) (*Account, SessionTokens, SignInMeta, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	now := s.clock().UTC()

	s.mu.RLock()
	acctID, exists := s.accountByMail[normEmail]
	var pwHash string
	var inBackoff bool
	var failedCount int
	if exists {
		if a := s.accountsByID[acctID]; a != nil {
			pwHash = a.PasswordHash
			failedCount = a.FailedLoginCount
			if a.BackoffUntil != nil && now.Before(*a.BackoffUntil) {
				inBackoff = true
			}
		} else {
			exists = false
		}
	}
	if !exists {
		if b := s.unknownBackoff[normEmail]; b != nil {
			failedCount = b.count
			if now.Before(b.until) {
				inBackoff = true
			}
		}
	}
	s.mu.RUnlock()

	if inBackoff {
		return nil, SessionTokens{}, SignInMeta{FailedAttempts: failedCount}, ErrLoginBackoff
	}

	if !exists {
		// Perform identical Argon2id work to prevent email enumeration timing side-channels (TC-801-4).
		_ = VerifyPassword(password, s.dummyHash)
		attempts := s.recordUnknownLoginFailure(normEmail, now)
		return nil, SessionTokens{}, SignInMeta{FailedAttempts: attempts}, ErrInvalidCredentials
	}

	if !VerifyPassword(password, pwHash) {
		attempts := s.recordAccountLoginFailure(acctID, now)
		return nil, SessionTokens{}, SignInMeta{FailedAttempts: attempts}, ErrInvalidCredentials
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now = s.clock().UTC()
	acct, ok := s.accountsByID[acctID]
	if !ok || acct == nil {
		return nil, SessionTokens{}, SignInMeta{}, ErrInvalidCredentials
	}
	if acct.BackoffUntil != nil && now.Before(*acct.BackoffUntil) {
		return nil, SessionTokens{}, SignInMeta{FailedAttempts: acct.FailedLoginCount}, ErrLoginBackoff
	}
	if acct.Status != "active" {
		return nil, SessionTokens{}, SignInMeta{}, ErrAccountSuspended
	}
	if !acct.EmailVerified {
		return nil, SessionTokens{}, SignInMeta{}, ErrEmailNotVerified
	}

	var meta SignInMeta
	if acct.MFAEnabled {
		totp := strings.TrimSpace(totpCode)
		rec := strings.TrimSpace(recoveryCode)
		if totp == "" && rec == "" {
			return nil, SessionTokens{}, SignInMeta{FailedAttempts: acct.FailedLoginCount}, ErrMFARequired
		}
		if totp != "" {
			step, ok := VerifyTOTPCode(acct.TOTPSecret, totp, now, acct.LastTOTPStep)
			if !ok {
				attempts := recordLoginFailureLocked(acct, now)
				return nil, SessionTokens{}, SignInMeta{FailedAttempts: attempts}, ErrInvalidTOTP
			}
			acct.LastTOTPStep = step
		} else {
			idx := findRecoveryCodeHash(acct.RecoveryCodeHashes, rec)
			if idx < 0 {
				attempts := recordLoginFailureLocked(acct, now)
				return nil, SessionTokens{}, SignInMeta{FailedAttempts: attempts}, ErrInvalidRecoveryCode
			}
			// Atomically consume single-use recovery code, revoke all prior sessions, and set 24h cooldown (AC-803-5).
			acct.RecoveryCodeHashes = append(acct.RecoveryCodeHashes[:idx], acct.RecoveryCodeHashes[idx+1:]...)
			s.revokeAccountSessionsLocked(acct.ID)
			cooldown := now.Add(RecoveryCooldownTTL)
			acct.RecoveryCooldownUntil = &cooldown
			meta.UsedRecoveryCode = true
		}
	}

	// Reset progressive backoff on successful sign-in.
	acct.FailedLoginCount = 0
	acct.BackoffUntil = nil

	// Track known device labels for new-device detection (AC-803-7).
	dev := strings.TrimSpace(deviceLabel)
	if dev != "" && !containsString(acct.KnownDevices, dev) {
		acct.KnownDevices = append(acct.KnownDevices, dev)
		if len(acct.KnownDevices) > maxKnownDevicesPerAcct {
			acct.KnownDevices = acct.KnownDevices[len(acct.KnownDevices)-maxKnownDevicesPerAcct:]
		}
		meta.NewDevice = true
	}

	tokens, err := s.createSessionLocked(acct.ID, deviceLabel, now)
	if err != nil {
		return nil, SessionTokens{}, SignInMeta{}, err
	}
	return cloneAccount(acct), tokens, meta, nil
}

// BeginTOTPEnroll generates a pending 160-bit TOTP secret and otpauth:// URI for accountID (F-803).
func (s *Service) BeginTOTPEnroll(accountID string) (string, string, error) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return "", "", ErrInvalidCredentials
	}
	acct.PendingTOTPSecret = secret
	uri := FormatOTPAuthURI(DefaultTOTPIssuer, acct.Email, secret)
	return secret, uri, nil
}

// ConfirmTOTPEnroll verifies totpCode against PendingTOTPSecret, activates MFA, records LastTOTPStep
// to prevent replay, and returns 8 newly generated single-use recovery codes once.
func (s *Service) ConfirmTOTPEnroll(accountID, totpCode string) ([]string, error) {
	rawCodes, codeHashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return nil, ErrInvalidCredentials
	}
	if acct.PendingTOTPSecret == "" {
		return nil, ErrInvalidTOTP
	}
	step, ok := VerifyTOTPCode(acct.PendingTOTPSecret, totpCode, now, 0)
	if !ok {
		return nil, ErrInvalidTOTP
	}
	acct.TOTPSecret = acct.PendingTOTPSecret
	acct.PendingTOTPSecret = ""
	acct.MFAEnabled = true
	acct.MustSetupMFA = false
	acct.LastTOTPStep = step
	acct.RecoveryCodeHashes = codeHashes
	return rawCodes, nil
}

// DisableMFA executes pauseConnections() BEFORE clearing MFAEnabled/TOTPSecret (fail-closed rollback
// if pauseConnections returns an error, TC-803-7), then disables MFA and revokes all OTHER sessions.
func (s *Service) DisableMFA(accountID, currentSessionID string, pauseConnections func() error) error {
	s.mu.RLock()
	_, exists := s.accountsByID[accountID]
	s.mu.RUnlock()
	if !exists {
		return ErrInvalidCredentials
	}

	if pauseConnections != nil {
		if err := pauseConnections(); err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return ErrInvalidCredentials
	}
	acct.MFAEnabled = false
	acct.TOTPSecret = ""
	acct.PendingTOTPSecret = ""
	acct.LastTOTPStep = 0
	acct.RecoveryCodeHashes = nil
	s.revokeOtherSessionsLocked(accountID, currentSessionID)
	return nil
}

// RegenerateRecoveryCodes replaces recovery codes with 8 fresh single-use codes and revokes all other sessions (F-803 MUST 3).
func (s *Service) RegenerateRecoveryCodes(accountID, currentSessionID string) ([]string, error) {
	rawCodes, codeHashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return nil, ErrInvalidCredentials
	}
	acct.RecoveryCodeHashes = codeHashes
	s.revokeOtherSessionsLocked(accountID, currentSessionID)
	return rawCodes, nil
}

// IssueAdminResetToken runs pauseConnections() first (fail-closed rollback on failure, TC-803-11),
// then atomically revokes all target sessions, wipes MFA & recovery codes, and stores a 24h SHA-256
// hashed single-use AdminResetToken (OD-135).
func (s *Service) IssueAdminResetToken(targetAccountID, issuedBy string, pauseConnections func() error) (string, time.Time, error) {
	s.mu.RLock()
	_, exists := s.accountsByID[targetAccountID]
	s.mu.RUnlock()
	if !exists {
		return "", time.Time{}, ErrInvalidCredentials
	}

	rawToken, err := generateOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}

	if pauseConnections != nil {
		if err := pauseConnections(); err != nil {
			return "", time.Time{}, err
		}
	}

	now := s.clock().UTC()
	exp := now.Add(DefaultAdminResetTTL)
	tokHash := hashToken(rawToken)

	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[targetAccountID]
	if !ok || acct == nil {
		return "", time.Time{}, ErrInvalidCredentials
	}
	s.revokeAccountSessionsLocked(targetAccountID)
	acct.MFAEnabled = false
	acct.TOTPSecret = ""
	acct.PendingTOTPSecret = ""
	acct.LastTOTPStep = 0
	acct.RecoveryCodeHashes = nil
	acct.MustSetupMFA = true

	s.adminResetByHash[tokHash] = &AdminResetToken{
		TokenHash:       tokHash,
		TargetAccountID: targetAccountID,
		IssuedBy:        strings.TrimSpace(issuedBy),
		ExpiresAt:       exp,
		CreatedAt:       now,
	}
	return rawToken, exp, nil
}

// RedeemAdminResetToken validates a 24h single-use admin reset token, sets a new Argon2id password,
// requires MFA setup (MustSetupMFA=true), and consumes the token (OD-135).
func (s *Service) RedeemAdminResetToken(rawToken, newPassword string) (*Account, error) {
	raw := strings.TrimSpace(rawToken)
	if raw == "" {
		return nil, ErrResetTokenInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	// Pre-check before Argon2id work.
	s.mu.RLock()
	preRec, ok := s.adminResetByHash[tokHash]
	validPre := ok && preRec != nil && preRec.UsedAt == nil && now.Before(preRec.ExpiresAt)
	s.mu.RUnlock()
	if !validPre {
		return nil, ErrResetTokenInvalid
	}

	hash, err := HashPassword(newPassword)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.clock().UTC()
	rec, ok := s.adminResetByHash[tokHash]
	if !ok || rec == nil || rec.UsedAt != nil || !now.Before(rec.ExpiresAt) {
		return nil, ErrResetTokenInvalid
	}
	acct, ok := s.accountsByID[rec.TargetAccountID]
	if !ok || acct == nil {
		return nil, ErrResetTokenInvalid
	}

	usedAt := now
	rec.UsedAt = &usedAt
	acct.PasswordHash = hash
	acct.MustSetupMFA = true
	acct.FailedLoginCount = 0
	acct.BackoffUntil = nil
	acct.FailedReauthCount = 0
	acct.ReauthBackoffUntil = nil
	s.revokeAccountSessionsLocked(acct.ID)
	return cloneAccount(acct), nil
}

// --- Session Management (F-804) ---

// CreateSession mints a new session and refresh token family for accountID.
func (s *Service) CreateSession(accountID, deviceLabel string) (SessionTokens, error) {
	now := s.clock().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createSessionLocked(accountID, deviceLabel, now)
}

func (s *Service) createSessionLocked(accountID, deviceLabel string, now time.Time) (SessionTokens, error) {
	if _, ok := s.accountsByID[accountID]; !ok {
		return SessionTokens{}, ErrInvalidCredentials
	}
	rawAccess, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, err
	}
	rawRefresh, err := generateOpaqueToken()
	if err != nil {
		return SessionTokens{}, err
	}

	sessID := newID("sess")
	familyID := newID("fam")
	accessExp := now.Add(s.accessTTL)
	refreshExp := now.Add(s.refreshTTL)

	accessHash := hashToken(rawAccess)
	refreshHash := hashToken(rawRefresh)

	s.sessionsByID[sessID] = &SessionRecord{
		ID:              sessID,
		AccountID:       accountID,
		FamilyID:        familyID,
		AccessTokenHash: accessHash,
		DeviceLabel:     deviceLabel,
		ExpiresAt:       accessExp,
		CreatedAt:       now,
		LastUsedAt:      now,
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
// using a bounded <=30s cache invalidated immediately on revocation (QA-08) and updates LastUsedAt (F-804).
func (s *Service) AuthenticateToken(rawAccessToken string) (Principal, error) {
	raw := strings.TrimSpace(rawAccessToken)
	if raw == "" {
		return Principal{}, ErrSessionInvalid
	}
	tokHash := hashToken(raw)
	now := s.clock().UTC()

	s.mu.RLock()
	if c, ok := s.cache[tokHash]; ok && now.Sub(c.cachedAt) < s.cacheTTL && now.Before(c.sessionExp) {
		p := c.principal
		needTouch := now.After(c.lastUsedAt)
		s.mu.RUnlock()
		if needTouch {
			s.mu.Lock()
			if cur, exists := s.sessionsByID[p.SessionID]; exists && !cur.Revoked && cur.AccessTokenHash == tokHash {
				if cur.LastUsedAt.IsZero() || now.After(cur.LastUsedAt) {
					cur.LastUsedAt = now
				}
				if ce, ok2 := s.cache[tokHash]; ok2 {
					ce.lastUsedAt = cur.LastUsedAt
					s.cache[tokHash] = ce
				}
			}
			s.mu.Unlock()
		}
		return p, nil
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
		if cur.LastUsedAt.IsZero() || now.After(cur.LastUsedAt) {
			cur.LastUsedAt = now
		}
		s.cache[tokHash] = cachedSession{
			principal:  p,
			cachedAt:   now,
			sessionExp: exp,
			lastUsedAt: cur.LastUsedAt,
		}
	}
	s.mu.Unlock()
	return p, nil
}

// RotateRefreshToken rotates a refresh token once, preserving DeviceLabel, and detects stolen refresh token reuse (ADR-009, F-804).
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

	// Invalidate previous access token for this session while preserving DeviceLabel.
	var deviceLabel string
	if oldSess, ok := s.sessionsByID[rec.SessionID]; ok {
		deviceLabel = oldSess.DeviceLabel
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
		DeviceLabel:     deviceLabel,
		ExpiresAt:       accessExp,
		CreatedAt:       now,
		LastUsedAt:      now,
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

// ListActiveSessions returns sanitized active sessions for accountID with zero token hashes (F-804).
func (s *Service) ListActiveSessions(accountID, currentSessionID string) []PublicSession {
	now := s.clock().UTC()
	s.mu.RLock()
	out := make([]PublicSession, 0)
	for _, sess := range s.sessionsByID {
		if sess.AccountID != accountID || sess.Revoked || !now.Before(sess.ExpiresAt) {
			continue
		}
		lastUsed := sess.LastUsedAt
		if lastUsed.IsZero() {
			lastUsed = sess.CreatedAt
		}
		out = append(out, PublicSession{
			ID:          sess.ID,
			DeviceLabel: sess.DeviceLabel,
			CreatedAt:   sess.CreatedAt,
			LastUsedAt:  lastUsed,
			ExpiresAt:   sess.ExpiresAt,
			IsCurrent:   sess.ID == currentSessionID,
		})
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsCurrent != out[j].IsCurrent {
			return out[i].IsCurrent
		}
		if !out[i].LastUsedAt.Equal(out[j].LastUsedAt) {
			return out[i].LastUsedAt.After(out[j].LastUsedAt)
		}
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Service) nowUTC() time.Time {
	if s.clock == nil {
		return time.Now().UTC()
	}
	return s.clock().UTC()
}

// IsSessionActive reports whether sessionID exists, belongs to accountID, is not revoked,
// and has not expired (F-702 active session check).
func (s *Service) IsSessionActive(accountID, sessionID string) bool {
	if accountID == "" || sessionID == "" {
		return false
	}
	now := s.nowUTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessionsByID[sessionID]
	if !ok || sess == nil {
		return false
	}
	if sess.AccountID != accountID || sess.Revoked {
		return false
	}
	if acct, exists := s.accountsByID[accountID]; exists && acct != nil && acct.Status != "active" {
		return false
	}
	return now.Before(sess.ExpiresAt)
}

// RevokeSessionForAccount revokes sessionID only if it belongs to accountID (ownership check, F-804).
func (s *Service) RevokeSessionForAccount(accountID, sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessionsByID[sessionID]
	if !ok || sess == nil || sess.AccountID != accountID || sess.Revoked {
		return false
	}
	sess.Revoked = true
	delete(s.sessionByHash, sess.AccessTokenHash)
	delete(s.cache, sess.AccessTokenHash)
	if sess.FamilyID != "" {
		s.revokeFamilyLocked(sess.FamilyID)
	} else {
		for _, r := range s.refreshByHash {
			if r.SessionID == sessionID {
				r.Revoked = true
			}
		}
	}
	return true
}

// RevokeOtherSessions revokes every active session and refresh token family for accountID except keepSessionID (F-804).
// Returns the number of sessions newly revoked.
func (s *Service) RevokeOtherSessions(accountID, keepSessionID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeOtherSessionsLocked(accountID, keepSessionID)
}

// PruneEndedSessions deletes revoked or expired session records and revoked/expired refresh records (F-804 / F-821).
// Preserves unexpired used refresh tokens whose families are still active so reuse detection remains intact.
func (s *Service) PruneEndedSessions(now time.Time) int {
	if now.IsZero() {
		now = s.clock().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for id, sess := range s.sessionsByID {
		if sess.Revoked || !now.Before(sess.ExpiresAt) {
			delete(s.sessionByHash, sess.AccessTokenHash)
			delete(s.cache, sess.AccessTokenHash)
			delete(s.sessionsByID, id)
			pruned++
		}
	}
	for h, rr := range s.refreshByHash {
		if rr.Revoked || !now.Before(rr.ExpiresAt) {
			delete(s.refreshByHash, h)
		}
	}
	return pruned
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

func (s *Service) revokeOtherSessionsLocked(accountID, keepSessionID string) int {
	var keepFamilyID string
	if keepSessionID != "" {
		if keepSess, ok := s.sessionsByID[keepSessionID]; ok && keepSess != nil && keepSess.AccountID == accountID {
			keepFamilyID = keepSess.FamilyID
		}
	}
	revoked := 0
	for _, sess := range s.sessionsByID {
		if sess.AccountID == accountID && sess.ID != keepSessionID && !sess.Revoked {
			sess.Revoked = true
			delete(s.sessionByHash, sess.AccessTokenHash)
			delete(s.cache, sess.AccessTokenHash)
			revoked++
		}
	}
	for _, r := range s.refreshByHash {
		if r.AccountID == accountID && r.SessionID != keepSessionID && (keepFamilyID == "" || r.FamilyID != keepFamilyID) {
			r.Revoked = true
		}
	}
	return revoked
}

func (s *Service) purgeAccountCacheLocked(accountID string) {
	for tokHash, c := range s.cache {
		if c.principal.AccountID == accountID {
			delete(s.cache, tokHash)
		}
	}
}

// --- Step-Up Re-Auth (F-805) ---

// IssueReauthToken verifies password for accountID (and enforces TOTP when MFA is enabled)
// and issues a 5-minute single-use re-authentication token bound to (accountID, sessionID) and optional BoundChange (F-805).
func (s *Service) IssueReauthToken(accountID, sessionID, password string, bound *BoundChange) (string, time.Time, error) {
	return s.IssueReauthTokenWithMFA(accountID, sessionID, password, "", bound)
}

// IssueReauthTokenWithMFA verifies password (+ valid TOTP when MFA is enabled), enforces progressive backoff,
// and issues a 5-minute single-use re-authentication token bound to (accountID, sessionID) and optional BoundChange (F-805).
func (s *Service) IssueReauthTokenWithMFA(accountID, sessionID, password, totpCode string, bound *BoundChange) (string, time.Time, error) {
	now := s.clock().UTC()

	s.mu.RLock()
	acct := s.accountsByID[accountID]
	sess := s.sessionsByID[sessionID]
	var pwHash string
	validSess := acct != nil && acct.Status == "active" && sess != nil && !sess.Revoked && sess.AccountID == accountID && now.Before(sess.ExpiresAt)
	inBackoff := acct != nil && acct.ReauthBackoffUntil != nil && now.Before(*acct.ReauthBackoffUntil)
	if acct != nil {
		pwHash = acct.PasswordHash
	}
	s.mu.RUnlock()

	if !validSess {
		_ = VerifyPassword(password, s.dummyHash)
		return "", time.Time{}, ErrSessionInvalid
	}
	if inBackoff {
		return "", time.Time{}, ErrReauthBackoff
	}
	if !VerifyPassword(password, pwHash) {
		s.recordAccountReauthFailure(accountID, now)
		return "", time.Time{}, ErrInvalidCredentials
	}

	raw, err := generateOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now = s.clock().UTC()
	acct = s.accountsByID[accountID]
	sess = s.sessionsByID[sessionID]
	if acct == nil || acct.Status != "active" || sess == nil || sess.Revoked || sess.AccountID != accountID || !now.Before(sess.ExpiresAt) {
		return "", time.Time{}, ErrSessionInvalid
	}
	if acct.ReauthBackoffUntil != nil && now.Before(*acct.ReauthBackoffUntil) {
		return "", time.Time{}, ErrReauthBackoff
	}
	if acct.MFAEnabled {
		step, ok := VerifyTOTPCode(acct.TOTPSecret, totpCode, now, acct.LastTOTPStep)
		if !ok {
			recordReauthFailureLocked(acct, now)
			return "", time.Time{}, ErrInvalidTOTP
		}
		acct.LastTOTPStep = step
	}

	// Reset reauth backoff on success.
	acct.FailedReauthCount = 0
	acct.ReauthBackoffUntil = nil

	exp := now.Add(s.reauthTTL)
	tokHash := hashToken(raw)
	rec := &reauthRecord{
		TokenHash: tokHash,
		AccountID: accountID,
		SessionID: sessionID,
		ExpiresAt: exp,
	}
	if bound != nil && (bound.Kind != "" || bound.WorkspaceID != "" || bound.TargetID != "" || bound.ParamsDigest != "") {
		rec.Bound = *bound
		rec.HasBound = true
	}
	s.reauthByHash[tokHash] = rec
	return raw, exp, nil
}

// ConsumeReauthToken atomically validates and consumes a single-use 5-minute re-auth token (F-805).
// Rejects expired, already-used, cross-session, unbound-when-bound-expected, or bound-change-mismatched tokens.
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

	// F-805 strict binding: if caller requires a bound kind, an unbound token MUST be rejected.
	if expected != nil && expected.Kind != "" {
		if !rec.HasBound || rec.Bound.Kind != expected.Kind {
			return ErrReauthBoundMismatch
		}
	}
	if rec.HasBound {
		if expected == nil {
			return ErrReauthBoundMismatch
		}
		if rec.Bound.Kind != "" && rec.Bound.Kind != expected.Kind {
			return ErrReauthBoundMismatch
		}
		if rec.Bound.WorkspaceID != "" && expected.WorkspaceID != "" && rec.Bound.WorkspaceID != expected.WorkspaceID {
			return ErrReauthBoundMismatch
		}
		if rec.Bound.TargetID != "" && rec.Bound.TargetID != expected.TargetID {
			return ErrReauthBoundMismatch
		}
		if rec.Bound.ParamsDigest != "" && rec.Bound.ParamsDigest != expected.ParamsDigest {
			return ErrReauthBoundMismatch
		}
	}

	// Atomically mark consumed so any replay is rejected 100% (TC-805-7).
	rec.Used = true
	rec.UsedAt = now
	return nil
}

// PruneExpiredReauthTokens removes expired or already-used re-authentication tokens (F-805 / F-821).
func (s *Service) PruneExpiredReauthTokens(now time.Time) int {
	if now.IsZero() {
		now = s.clock().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for h, rec := range s.reauthByHash {
		if rec.Used || !now.Before(rec.ExpiresAt) {
			delete(s.reauthByHash, h)
			pruned++
		}
	}
	return pruned
}

// --- HTTP Cookie & Header Helpers ---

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

// --- Persistence Snapshot ---

// Snapshot holds serializable auth accounts, sessions, refresh tokens, invites,
// email verification tokens, and admin reset tokens for encrypted persistence.
type Snapshot struct {
	Accounts          []*Account          `json:"accounts"`
	Sessions          []*SessionRecord    `json:"sessions,omitempty"`
	RefreshTokens     []*RefreshRecord    `json:"refresh_tokens,omitempty"`
	Invites           []*InstallInvite    `json:"invites,omitempty"`
	EmailVerifyTokens []*EmailVerifyToken `json:"email_verify_tokens,omitempty"`
	AdminResetTokens  []*AdminResetToken  `json:"admin_reset_tokens,omitempty"`
}

// ExportSnapshot returns a deep copy of all persisted auth state.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	accts := make([]*Account, 0, len(s.accountsByID))
	for _, a := range s.accountsByID {
		accts = append(accts, cloneAccount(a))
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
	invites := make([]*InstallInvite, 0, len(s.invitesByID))
	for _, inv := range s.invitesByID {
		invites = append(invites, cloneInvite(inv))
	}
	emailVerifies := make([]*EmailVerifyToken, 0, len(s.emailVerifyByHash))
	for _, ev := range s.emailVerifyByHash {
		emailVerifies = append(emailVerifies, cloneEmailVerifyToken(ev))
	}
	adminResets := make([]*AdminResetToken, 0, len(s.adminResetByHash))
	for _, ar := range s.adminResetByHash {
		adminResets = append(adminResets, cloneAdminResetToken(ar))
	}

	return Snapshot{
		Accounts:          accts,
		Sessions:          sessions,
		RefreshTokens:     refreshes,
		Invites:           invites,
		EmailVerifyTokens: emailVerifies,
		AdminResetTokens:  adminResets,
	}
}

// ImportSnapshot restores persisted accounts, sessions, refresh tokens, invites,
// email verification tokens, and admin reset tokens.
func (s *Service) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.cache)
	for _, a := range snap.Accounts {
		if a == nil || a.ID == "" || a.Email == "" {
			continue
		}
		cp := cloneAccount(a)
		s.accountsByID[cp.ID] = cp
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
	for _, inv := range snap.Invites {
		if inv == nil || inv.ID == "" {
			continue
		}
		cp := cloneInvite(inv)
		s.invitesByID[cp.ID] = cp
		if cp.TokenHash != "" {
			s.inviteByHash[cp.TokenHash] = cp.ID
		}
	}
	for _, ev := range snap.EmailVerifyTokens {
		if ev == nil || ev.TokenHash == "" {
			continue
		}
		cp := cloneEmailVerifyToken(ev)
		s.emailVerifyByHash[cp.TokenHash] = cp
	}
	for _, ar := range snap.AdminResetTokens {
		if ar == nil || ar.TokenHash == "" {
			continue
		}
		cp := cloneAdminResetToken(ar)
		s.adminResetByHash[cp.TokenHash] = cp
	}
}

// --- Internal Helpers ---

// computeBackoff returns progressive backoff after 3 failed attempts:
// 3 -> 2s, 4 -> 4s, 5 -> 8s, 6 -> 16s, 7+ -> 30s cap (NEVER permanent lock).
func computeBackoff(failCount int) time.Duration {
	if failCount < 3 {
		return 0
	}
	shift := failCount - 3
	if shift >= 4 {
		return 30 * time.Second
	}
	d := (2 * time.Second) << shift
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func recordLoginFailureLocked(acct *Account, now time.Time) int {
	acct.FailedLoginCount++
	if d := computeBackoff(acct.FailedLoginCount); d > 0 {
		until := now.Add(d)
		acct.BackoffUntil = &until
	}
	return acct.FailedLoginCount
}

func (s *Service) recordAccountLoginFailure(accountID string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return 0
	}
	return recordLoginFailureLocked(acct, now)
}

func (s *Service) recordUnknownLoginFailure(normEmail string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unknownBackoff) >= maxUnknownBackoffEntries {
		for k, v := range s.unknownBackoff {
			if !now.Before(v.until) {
				delete(s.unknownBackoff, k)
			}
		}
		if len(s.unknownBackoff) >= maxUnknownBackoffEntries {
			clear(s.unknownBackoff)
		}
	}
	b := s.unknownBackoff[normEmail]
	if b == nil {
		b = &unknownBackoffState{}
		s.unknownBackoff[normEmail] = b
	}
	b.count++
	if d := computeBackoff(b.count); d > 0 {
		b.until = now.Add(d)
	}
	return b.count
}

func recordReauthFailureLocked(acct *Account, now time.Time) int {
	acct.FailedReauthCount++
	if d := computeBackoff(acct.FailedReauthCount); d > 0 {
		until := now.Add(d)
		acct.ReauthBackoffUntil = &until
	}
	return acct.FailedReauthCount
}

func (s *Service) recordAccountReauthFailure(accountID string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accountsByID[accountID]
	if !ok || acct == nil {
		return 0
	}
	return recordReauthFailureLocked(acct, now)
}

func generateRecoveryCodes(count int) ([]string, []string, error) {
	rawCodes := make([]string, 0, count)
	hashes := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	for len(rawCodes) < count {
		var rnd [8]byte
		if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
			return nil, nil, fmt.Errorf("auth: generate recovery code: %w", err)
		}
		var b [9]byte
		for i := 0; i < 4; i++ {
			b[i] = recoveryAlphabet[int(rnd[i])%len(recoveryAlphabet)]
		}
		b[4] = '-'
		for i := 0; i < 4; i++ {
			b[5+i] = recoveryAlphabet[int(rnd[4+i])%len(recoveryAlphabet)]
		}
		code := string(b[:])
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		rawCodes = append(rawCodes, code)
		hashes = append(hashes, hashToken(normalizeRecoveryCode(code)))
	}
	return rawCodes, hashes, nil
}

func normalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func findRecoveryCodeHash(storedHashes []string, rawCode string) int {
	norm := normalizeRecoveryCode(rawCode)
	if len(norm) == 0 {
		return -1
	}
	candHash := []byte(hashToken(norm))
	matchedIdx := -1
	for i, h := range storedHashes {
		if subtle.ConstantTimeCompare(candHash, []byte(h)) == 1 && matchedIdx < 0 {
			matchedIdx = i
		}
	}
	return matchedIdx
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneAccount(a *Account) *Account {
	if a == nil {
		return nil
	}
	cp := *a
	cp.RecoveryCodeHashes = cloneStringSlice(a.RecoveryCodeHashes)
	cp.RecoveryCooldownUntil = cloneTimePtr(a.RecoveryCooldownUntil)
	cp.BackoffUntil = cloneTimePtr(a.BackoffUntil)
	cp.ReauthBackoffUntil = cloneTimePtr(a.ReauthBackoffUntil)
	cp.KnownDevices = cloneStringSlice(a.KnownDevices)
	cp.PreviewAckAt = cloneTimePtr(a.PreviewAckAt)
	return &cp
}

func cloneInvite(inv *InstallInvite) *InstallInvite {
	if inv == nil {
		return nil
	}
	cp := *inv
	cp.ConsumedAt = cloneTimePtr(inv.ConsumedAt)
	return &cp
}

func cloneEmailVerifyToken(ev *EmailVerifyToken) *EmailVerifyToken {
	if ev == nil {
		return nil
	}
	cp := *ev
	cp.UsedAt = cloneTimePtr(ev.UsedAt)
	return &cp
}

func cloneAdminResetToken(ar *AdminResetToken) *AdminResetToken {
	if ar == nil {
		return nil
	}
	cp := *ar
	cp.UsedAt = cloneTimePtr(ar.UsedAt)
	return &cp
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

func newID(_ string) string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
