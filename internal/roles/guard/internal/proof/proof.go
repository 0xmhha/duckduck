// SPDX-License-Identifier: AGPL-3.0-only

// Package proof implements Ed25519 VerdictProof signing and verification for
// DuckDuck's GP-3 and GP-4 egress enforcement points (ADR-015, QA-02, QA-20).
//
// Canonical signing format (verified identically by egress and sandboxd without
// cross-role imports):
//
//	fmt.Sprintf("dd-guard-proof-v1|%s|%s|%s|%s|%s|%s|%d|%d",
//	    p.GP, p.WorkspaceID, p.RunID, p.StepID, p.RequestHash, p.Verdict, p.IssuedAt, p.ExpiresAt)
package proof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
)

const (
	// ProofTTL is the strict 30-second validity window for GP-3/GP-4 proofs (ADR-015 decision 4).
	ProofTTL = 30 * time.Second
	// MaxFutureSkew tolerates at most 5 seconds of clock skew on IssuedAt.
	MaxFutureSkew = 5 * time.Second
)

var (
	ErrNilProof           = errors.New("guard proof: missing verdict proof")
	ErrInvalidKey         = errors.New("guard proof: invalid ed25519 public key")
	ErrInvalidProofFields = errors.New("guard proof: invalid guard point, verdict, or ttl")
	ErrProofMismatch      = errors.New("guard proof: bound context or payload hash mismatch")
	ErrProofExpired       = errors.New("guard proof: verdict proof expired or not yet valid")
	ErrInvalidSignature   = errors.New("guard proof: ed25519 signature verification failed")
)

// HashContent returns the lowercase hex SHA-256 digest of s.
func HashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// CanonicalProofBytes returns the canonical byte sequence signed by Ed25519.
// Format: "dd-guard-proof-v1|<gp>|<ws_id>|<run_id>|<step_id>|<req_hash>|<verdict>|<iat>|<exp>"
func CanonicalProofBytes(p *rpc.VerdictProof) []byte {
	if p == nil {
		return nil
	}
	return []byte(fmt.Sprintf(
		"dd-guard-proof-v1|%s|%s|%s|%s|%s|%s|%d|%d",
		p.GP,
		p.WorkspaceID,
		p.RunID,
		p.StepID,
		p.RequestHash,
		p.Verdict,
		p.IssuedAt,
		p.ExpiresAt,
	))
}

// SignVerdictProof mints a 30-second Ed25519 VerdictProof binding (gp, wsID, runID,
// stepID, reqHash, verdict). Returns nil if priv/keyID is invalid or if the guard
// point / verdict is not eligible for a passing proof (fail-closed).
func SignVerdictProof(
	priv ed25519.PrivateKey,
	keyID string,
	gp rpc.GuardPoint,
	wsID, runID, stepID, reqHash string,
	verdict rpc.GuardVerdict,
	now time.Time,
) *rpc.VerdictProof {
	if len(priv) != ed25519.PrivateKeySize || keyID == "" {
		return nil
	}
	if gp != rpc.GP3 && gp != rpc.GP4 {
		return nil
	}
	if verdict != rpc.VerdictAllow && verdict != rpc.VerdictMask {
		return nil
	}
	iat := now.UTC().Unix()
	exp := now.UTC().Add(ProofTTL).Unix()
	p := &rpc.VerdictProof{
		KeyID:       keyID,
		GP:          gp,
		WorkspaceID: wsID,
		RunID:       runID,
		StepID:      stepID,
		RequestHash: reqHash,
		Verdict:     verdict,
		IssuedAt:    iat,
		ExpiresAt:   exp,
	}
	p.Signature = ed25519.Sign(priv, CanonicalProofBytes(p))
	return p
}

// VerifyVerdictProof validates a VerdictProof's presence, GP/verdict eligibility,
// bound workspace/run/step/payload-hash, 30s TTL expiry, and Ed25519 signature.
func VerifyVerdictProof(
	pub ed25519.PublicKey,
	p *rpc.VerdictProof,
	expectedGP rpc.GuardPoint,
	expectedWS, expectedRun, expectedStep, expectedReqHash string,
	now time.Time,
) error {
	if p == nil {
		return ErrNilProof
	}
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidKey
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if p.GP != rpc.GP3 && p.GP != rpc.GP4 {
		return fmt.Errorf("%w: unsupported gp %q", ErrInvalidProofFields, p.GP)
	}
	if p.Verdict != rpc.VerdictAllow && p.Verdict != rpc.VerdictMask {
		return fmt.Errorf("%w: non-passing verdict %q", ErrInvalidProofFields, p.Verdict)
	}
	if p.ExpiresAt <= p.IssuedAt || p.ExpiresAt-p.IssuedAt > int64(ProofTTL.Seconds()) {
		return fmt.Errorf("%w: invalid ttl window", ErrInvalidProofFields)
	}
	if p.GP != expectedGP ||
		p.WorkspaceID != expectedWS ||
		p.RunID != expectedRun ||
		p.StepID != expectedStep ||
		subtle.ConstantTimeCompare([]byte(p.RequestHash), []byte(expectedReqHash)) != 1 {
		return ErrProofMismatch
	}
	nowUnix := now.UTC().Unix()
	if nowUnix > p.ExpiresAt {
		return ErrProofExpired
	}
	if p.IssuedAt > nowUnix+int64(MaxFutureSkew.Seconds()) {
		return ErrProofExpired
	}
	if !ed25519.Verify(pub, CanonicalProofBytes(p), p.Signature) {
		return ErrInvalidSignature
	}
	return nil
}
