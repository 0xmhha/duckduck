// SPDX-License-Identifier: AGPL-3.0-only

// Package guard implements DuckDuck's isolated guard evaluation engine and
// HTTP-over-UDS server (CP-23, CP-24, M-06, ADR-015).
package guard

import (
	"crypto/ed25519"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	internalproof "github.com/0xmhha/duckduck/internal/roles/guard/internal/proof"
)

// Proof verification errors re-exported from internal/proof.
var (
	ErrNilProof           = internalproof.ErrNilProof
	ErrInvalidKey         = internalproof.ErrInvalidKey
	ErrInvalidProofFields = internalproof.ErrInvalidProofFields
	ErrProofMismatch      = internalproof.ErrProofMismatch
	ErrProofExpired       = internalproof.ErrProofExpired
	ErrInvalidSignature   = internalproof.ErrInvalidSignature
)

// HashContent returns the lowercase hex SHA-256 digest of s.
func HashContent(s string) string {
	return internalproof.HashContent(s)
}

// CanonicalProofBytes returns the exact canonical byte string signed by Ed25519:
//
//	"dd-guard-proof-v1|<gp>|<ws_id>|<run_id>|<step_id>|<req_hash>|<verdict>|<iat>|<exp>"
func CanonicalProofBytes(p *rpc.VerdictProof) []byte {
	return internalproof.CanonicalProofBytes(p)
}

// SignVerdictProof signs a 30-second Ed25519 VerdictProof for GP-3 / GP-4.
func SignVerdictProof(
	priv ed25519.PrivateKey,
	keyID string,
	gp rpc.GuardPoint,
	wsID, runID, stepID, reqHash string,
	verdict rpc.GuardVerdict,
	now time.Time,
) *rpc.VerdictProof {
	return internalproof.SignVerdictProof(priv, keyID, gp, wsID, runID, stepID, reqHash, verdict, now)
}

// VerifyVerdictProof verifies an Ed25519 VerdictProof against expected context, hash, and TTL.
func VerifyVerdictProof(
	pub ed25519.PublicKey,
	p *rpc.VerdictProof,
	expectedGP rpc.GuardPoint,
	expectedWS, expectedRun, expectedStep, expectedReqHash string,
	now time.Time,
) error {
	return internalproof.VerifyVerdictProof(pub, p, expectedGP, expectedWS, expectedRun, expectedStep, expectedReqHash, now)
}
