// SPDX-License-Identifier: AGPL-3.0-only
// Package serviceauth implements F-828 inter-role Ed25519 service-identity
// tokens, compiled-in call allowlists, and Unix Domain Socket HTTP transport.
package serviceauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Role identifies one of the 6 isolated DuckDuck runtime processes (ADR-001).
type Role string

const (
	RoleCore     Role = "core"
	RoleEngine   Role = "engine"
	RoleGuard    Role = "guard"
	RoleEgress   Role = "egress"
	RoleSandboxd Role = "sandboxd"
	RoleKeys     Role = "keys"
)

const (
	HeaderServiceToken = "X-DuckDuck-Service-Token"
	MaxClockSkew       = 2 * time.Minute
	TokenTTL           = 60 * time.Second
)

var (
	ErrUnauthorizedRole = errors.New("serviceauth: unauthorized caller or invalid token")
	ErrCallForbidden    = errors.New("serviceauth: call pair not in compiled allowlist")
	ErrTokenExpired     = errors.New("serviceauth: token expired or clock skew exceeded")
)

// TokenClaims are signed by the caller's Ed25519 service-identity private key.
type TokenClaims struct {
	Caller   Role   `json:"caller"`
	Callee   Role   `json:"callee"`
	Action   string `json:"action"`
	IssuedAt int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// Identity holds the Ed25519 signing key for a role and the public keys of all peers.
type Identity struct {
	Self     Role
	PrivKey  ed25519.PrivateKey
	PeerKeys map[Role]ed25519.PublicKey
}

// KeyBundle maps all 6 roles to their keypairs (used by local dev supervisor & tests).
type KeyBundle struct {
	Private map[Role]ed25519.PrivateKey
	Public  map[Role]ed25519.PublicKey
}

// GenerateDevKeyBundle creates fresh Ed25519 identities for all 6 roles.
func GenerateDevKeyBundle() (*KeyBundle, error) {
	kb := &KeyBundle{
		Private: make(map[Role]ed25519.PrivateKey, 6),
		Public:  make(map[Role]ed25519.PublicKey, 6),
	}
	for _, r := range []Role{RoleCore, RoleEngine, RoleGuard, RoleEgress, RoleSandboxd, RoleKeys} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, fmt.Errorf("generate key for %s: %w", r, err)
		}
		kb.Private[r] = priv
		kb.Public[r] = pub
	}
	return kb, nil
}

// IdentityFor returns an Identity scoped to a single role.
func (kb *KeyBundle) IdentityFor(r Role) *Identity {
	peers := make(map[Role]ed25519.PublicKey, len(kb.Public))
	for k, v := range kb.Public {
		peers[k] = v
	}
	return &Identity{
		Self:     r,
		PrivKey:  kb.Private[r],
		PeerKeys: peers,
	}
}

// SignToken mints a short-lived Ed25519 service token bound to (caller, callee, action).
func (id *Identity) SignToken(callee Role, action string, now time.Time) (string, error) {
	if id == nil || len(id.PrivKey) != ed25519.PrivateKeySize {
		return "", ErrUnauthorizedRole
	}
	claims := TokenClaims{
		Caller:   id.Self,
		Callee:   callee,
		Action:   action,
		IssuedAt: now.UTC().Unix(),
		Exp:      now.UTC().Add(TokenTTL).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(id.PrivKey, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyToken verifies signature, audience, action, expiry, and compiled call allowlist.
func (id *Identity) VerifyToken(tok string, expectedAction string, now time.Time) (*TokenClaims, error) {
	if id == nil || tok == "" {
		return nil, ErrUnauthorizedRole
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return nil, ErrUnauthorizedRole
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrUnauthorizedRole
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrUnauthorizedRole
	}
	var claims TokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, ErrUnauthorizedRole
	}
	if claims.Callee != id.Self || claims.Action != expectedAction {
		return nil, ErrUnauthorizedRole
	}
	unixNow := now.UTC().Unix()
	if unixNow > claims.Exp+int64(MaxClockSkew.Seconds()) || claims.IssuedAt > unixNow+int64(MaxClockSkew.Seconds()) {
		return nil, ErrTokenExpired
	}
	pub, ok := id.PeerKeys[claims.Caller]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrUnauthorizedRole
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, ErrUnauthorizedRole
	}
	if !IsCallAllowed(claims.Caller, claims.Callee, claims.Action) {
		return nil, ErrCallForbidden
	}
	return &claims, nil
}

// compiledAllowlist encodes the closed inter-role call matrix (architecture.md 4.1, ADR-014, ADR-015, OD-162, OD-167).
var compiledAllowlist = map[string]struct{}{
	// -> keys (22+2 RPC actions)
	"core->keys:dek.wrap":               {},
	"core->keys:dek.unwrap":             {},
	"core->keys:dek.batch_unwrap":       {},
	"core->keys:dek.rewrap":             {},
	"core->keys:hmac.compute":           {},
	"core->keys:hmac.batch":             {},
	"core->keys:workspace_keys.create":  {},
	"core->keys:workspace_keys.destroy": {},
	"core->keys:account_key.create":     {},
	"core->keys:account_key.destroy":    {},
	"core->keys:secret.store":           {},
	"core->keys:secret.delete":          {},
	"core->keys:audit.sign_tip":         {},
	"core->keys:audit_pubkey.get":       {},
	"core->keys:key.rotate":             {},
	"core->keys:identity.revoke":        {},
	"engine->keys:dek.wrap":             {},
	"engine->keys:dek.unwrap":           {},
	"engine->keys:dek.batch_unwrap":     {},
	"engine->keys:hmac.compute":         {},
	"engine->keys:hmac.batch":           {},
	"engine->keys:run_key.create":       {},
	"engine->keys:run_key.destroy":      {},
	"engine->keys:guard_pubkey.get":     {},
	"guard->keys:dek.wrap":              {},
	"guard->keys:dek.unwrap":            {},
	"guard->keys:dek.batch_unwrap":      {},
	"guard->keys:hmac.compute":          {},
	"guard->keys:hmac.batch":            {},
	"guard->keys:guard_signkey.get":     {},
	"guard->keys:guard_pubkey.get":      {},
	"egress->keys:dek.wrap":             {},
	"egress->keys:dek.unwrap":           {},
	"egress->keys:secret.release":       {},
	"egress->keys:guard_pubkey.get":     {},
	"sandboxd->keys:dek.wrap":           {},
	"sandboxd->keys:dek.unwrap":         {},
	"sandboxd->keys:guard_pubkey.get":   {},

	// -> guard (4 request kinds per ADR-015)
	"core->guard:guard.check":          {},
	"core->guard:guard.config":         {},
	"core->guard:guard.false_positive": {},
	"core->guard:guard.events":         {},
	"engine->guard:guard.check":        {},
	"engine->guard:guard.restore":      {},
	"engine->guard:guard.run_end":      {},
	"egress->guard:guard.check":        {},
	"sandboxd->guard:guard.check":      {},

	// -> egress (ADR-014 single egress)
	"engine->egress:model.call":      {},
	"engine->egress:http.proxy":      {},
	"core->egress:http.proxy":        {},
	"core->egress:webhook.verify":    {},
	"core->egress:model.terms_sync":  {},
	"core->egress:model.test":        {},
	"guard->egress:http.proxy":       {},
	"sandboxd->egress:http.proxy":    {},
	"sandboxd->egress:surrogate.issue":  {},
	"sandboxd->egress:surrogate.revoke": {},
	"core->egress:surrogate.revoke":     {},

	// -> sandboxd
	"core->sandboxd:sandbox.status":         {},
	"core->sandboxd:sandbox.web_read":       {},
	"core->sandboxd:sandbox.file_inspect":   {},
	"core->sandboxd:sandbox.mcp_exec":       {},
	"core->sandboxd:sandbox.cleanup":        {},
	"core->sandboxd:sandbox.self_check":     {},
	"core->sandboxd:sandbox.records":        {},
	"core->sandboxd:sandbox.revoke_digest":  {},
	"core->sandboxd:sandbox.profile_limits": {},
	"engine->sandboxd:sandbox.status":       {},
	"engine->sandboxd:sandbox.web_read":     {},
	"engine->sandboxd:sandbox.file_inspect": {},
	"engine->sandboxd:sandbox.mcp_exec":     {},
	"engine->sandboxd:sandbox.cleanup":      {},

	// -> engine
	"core->engine:run.trigger":        {},
	"core->engine:run.resume":         {},
	"core->engine:run.emergency_stop": {},
	"core->engine:run.test":           {},
	"core->engine:run.compare":        {},
	"core->engine:run.status":         {},
	"core->engine:agent.unpause":      {},
	"core->engine:plugin.invalidate":  {},

	// -> core (internal plugin check, run updates & audit append)
	"engine->core:plugin.check":  {},
	"engine->core:run.update":    {},
	"engine->core:audit.append":  {},
	"guard->core:audit.append":   {},
	"egress->core:audit.append":  {},
	"sandboxd->core:audit.append":  {},
	"sandboxd->core:sandbox.alert": {},
	"keys->core:audit.append":      {},
}

// IsCallAllowed checks the compiled-in inter-role call matrix.
func IsCallAllowed(caller, callee Role, action string) bool {
	key := string(caller) + "->" + string(callee) + ":" + action
	_, ok := compiledAllowlist[key]
	return ok
}

type callerCtxKey struct{}

// CallerFromContext returns the verified caller role set by Middleware.
func CallerFromContext(ctx context.Context) (Role, bool) {
	r, ok := ctx.Value(callerCtxKey{}).(Role)
	return r, ok
}

// RequireCaller wraps an HTTP handler with F-828 Ed25519 token & allowlist enforcement.
func RequireCaller(id *Identity, action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get(HeaderServiceToken)
		claims, err := id.VerifyToken(tok, action, time.Now())
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, ErrCallForbidden) {
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		ctx := context.WithValue(r.Context(), callerCtxKey{}, claims.Caller)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// UDSClient sends authenticated JSON RPC calls over a Unix Domain Socket (or HTTP URL in tests).
type UDSClient struct {
	id         *Identity
	callee     Role
	socketPath string
	baseURL    string
	httpClient *http.Client
}

// NewUDSClient builds an internal RPC client targeting a peer role's Unix Domain Socket.
func NewUDSClient(id *Identity, callee Role, socketPath string, timeout time.Duration) *UDSClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &UDSClient{
		id:         id,
		callee:     callee,
		socketPath: socketPath,
		baseURL:    "http://unix",
		httpClient: &http.Client{Transport: tr, Timeout: timeout},
	}
}

// NewInProcessClient builds an internal RPC client against an in-process http.RoundTripper or base URL (tests only).
func NewInProcessClient(id *Identity, callee Role, baseURL string, rt http.RoundTripper, timeout time.Duration) *UDSClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &UDSClient{
		id:         id,
		callee:     callee,
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Transport: rt, Timeout: timeout},
	}
}

// PostJSON sends a signed F-828 JSON POST request and decodes the response.
func (c *UDSClient) PostJSON(ctx context.Context, path, action string, reqBody, respBody any) error {
	if c == nil {
		return errors.New("serviceauth: nil client")
	}
	if !IsCallAllowed(c.id.Self, c.callee, action) {
		return fmt.Errorf("%w: %s->%s:%s", ErrCallForbidden, c.id.Self, c.callee, action)
	}
	tok, err := c.id.SignToken(c.callee, action, time.Now())
	if err != nil {
		return err
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderServiceToken, tok)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("rpc %s->%s %s failed (%d): %s", c.id.Self, c.callee, action, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if respBody != nil && len(body) > 0 {
		if err := json.Unmarshal(body, respBody); err != nil {
			return fmt.Errorf("decode rpc response %s: %w", action, err)
		}
	}
	return nil
}

// ListenUDS creates a 0600-permissioned Unix Domain Socket listener for a role server.
func ListenUDS(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}
