// SPDX-License-Identifier: AGPL-3.0-only

// Package envelope implements DuckDuck's AES-256-GCM record-body envelope encryption
// with deterministic tenant/record AAD binding (DP-02, ADR-025, OD-169).
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// DEKSize is the required AES-256 Data Encryption Key size in bytes.
	DEKSize = 32
	// NonceSize is the standard AES-GCM 96-bit nonce size in bytes.
	NonceSize = 12
	// EnvelopeVersion is the current JSON body wrapper schema version (OD-169).
	EnvelopeVersion = 1

	// BodyAADPrefix is the domain-separation prefix for encrypted record bodies.
	BodyAADPrefix = "dd-body-aad-v1"
	// DEKAADPrefix is the domain-separation prefix for wrapped DEKs.
	DEKAADPrefix = "dd-dek-aad-v1"
)

var (
	// ErrInvalidDEK indicates a DEK whose length is not 32 bytes.
	ErrInvalidDEK = errors.New("envelope: DEK must be 32 bytes (AES-256)")
	// ErrInvalidAADParams indicates missing or delimiter-contaminated AAD metadata.
	ErrInvalidAADParams = errors.New("envelope: invalid AAD parameters")
	// ErrInvalidCiphertext indicates a ciphertext shorter than nonce + GCM tag.
	ErrInvalidCiphertext = errors.New("envelope: invalid or truncated ciphertext")
	// ErrAADVerificationFailed indicates AES-256-GCM authentication or AAD verification failure.
	ErrAADVerificationFailed = errors.New("envelope: AES-GCM decryption or AAD verification failed")
	// ErrUnsupportedVersion indicates an unknown JSON envelope version.
	ErrUnsupportedVersion = errors.New("envelope: unsupported body envelope version")
)

type bodyWrapper struct {
	V    int `json:"v"`
	Data any `json:"data"`
}

type bodyUnwrapper struct {
	V    int             `json:"v"`
	Data json.RawMessage `json:"data"`
}

// GenerateDEK generates a fresh cryptographically random 32-byte AES-256 DEK.
func GenerateDEK() ([]byte, error) {
	dek := make([]byte, DEKSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		Zeroize(dek)
		return nil, fmt.Errorf("envelope: generate DEK: %w", err)
	}
	return dek, nil
}

// Zeroize overwrites sensitive byte slices with zeroes (best-effort memory hygiene, DP-05).
func Zeroize(b []byte) {
	clear(b)
}

// BuildBodyAAD constructs the deterministic record-body AAD:
//
//	dd-body-aad-v1|<table>|<scope>|<scopeID>|<recordID>
func BuildBodyAAD(table, scope, scopeID, recordID string) ([]byte, error) {
	return buildAAD(BodyAADPrefix, table, scope, scopeID, recordID)
}

// BuildDEKAAD constructs the deterministic wrapped-DEK AAD:
//
//	dd-dek-aad-v1|<table>|<scope>|<scopeID>|<recordID>
func BuildDEKAAD(table, scope, scopeID, recordID string) ([]byte, error) {
	return buildAAD(DEKAADPrefix, table, scope, scopeID, recordID)
}

func buildAAD(prefix, table, scope, scopeID, recordID string) ([]byte, error) {
	if err := validateAADField("table", table, true); err != nil {
		return nil, err
	}
	if err := validateAADField("scope", scope, true); err != nil {
		return nil, err
	}
	// Installation-scoped records may omit scopeID; tenant-scoped records MUST bind scopeID.
	requireScopeID := scope != "installation"
	if err := validateAADField("scopeID", scopeID, requireScopeID); err != nil {
		return nil, err
	}
	if err := validateAADField("recordID", recordID, true); err != nil {
		return nil, err
	}

	var b strings.Builder
	b.Grow(len(prefix) + len(table) + len(scope) + len(scopeID) + len(recordID) + 4)
	b.WriteString(prefix)
	b.WriteByte('|')
	b.WriteString(table)
	b.WriteByte('|')
	b.WriteString(scope)
	b.WriteByte('|')
	b.WriteString(scopeID)
	b.WriteByte('|')
	b.WriteString(recordID)
	return []byte(b.String()), nil
}

func validateAADField(name, val string, required bool) error {
	trimmed := strings.TrimSpace(val)
	if required && trimmed == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidAADParams, name)
	}
	if trimmed != val {
		return fmt.Errorf("%w: %s must not have leading or trailing whitespace", ErrInvalidAADParams, name)
	}
	if strings.ContainsAny(val, "|\x00\r\n") {
		return fmt.Errorf("%w: %s contains forbidden delimiter characters", ErrInvalidAADParams, name)
	}
	return nil
}

// EncryptBody wraps plaintextObj in {"v":1,"data":...} (OD-169) and encrypts it with
// AES-256-GCM using a fresh 12-byte random nonce prepended to the ciphertext and AAD
// bound to dd-body-aad-v1|<table>|<scope>|<scopeID>|<recordID>.
func EncryptBody(table, scope, scopeID, recordID string, dek []byte, plaintextObj any) ([]byte, error) {
	if len(dek) != DEKSize {
		return nil, ErrInvalidDEK
	}
	aad, err := BuildBodyAAD(table, scope, scopeID, recordID)
	if err != nil {
		return nil, err
	}

	plainJSON, err := json.Marshal(bodyWrapper{
		V:    EnvelopeVersion,
		Data: plaintextObj,
	})
	if err != nil {
		return nil, fmt.Errorf("envelope: marshal body: %w", err)
	}
	defer Zeroize(plainJSON)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("envelope: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("envelope: init GCM: %w", err)
	}

	out := make([]byte, NonceSize, NonceSize+len(plainJSON)+gcm.Overhead())
	if _, err := io.ReadFull(rand.Reader, out[:NonceSize]); err != nil {
		return nil, fmt.Errorf("envelope: generate nonce: %w", err)
	}
	out = gcm.Seal(out, out[:NonceSize], plainJSON, aad)
	return out, nil
}

// DecryptBody authenticates ciphertext against the deterministic AAD
// dd-body-aad-v1|<table>|<scope>|<scopeID>|<recordID>, verifies {"v":1,...}, and
// unmarshals the "data" payload into out. Fails closed on any key, tag, or AAD mismatch.
func DecryptBody(table, scope, scopeID, recordID string, dek []byte, ciphertext []byte, out any) error {
	if len(dek) != DEKSize {
		return ErrInvalidDEK
	}
	aad, err := BuildBodyAAD(table, scope, scopeID, recordID)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return fmt.Errorf("envelope: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("envelope: init GCM: %w", err)
	}
	if len(ciphertext) < NonceSize+gcm.Overhead() {
		return ErrInvalidCiphertext
	}

	nonce := ciphertext[:NonceSize]
	sealed := ciphertext[NonceSize:]

	plainJSON, err := gcm.Open(nil, nonce, sealed, aad)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAADVerificationFailed, err)
	}
	defer Zeroize(plainJSON)

	var env bodyUnwrapper
	if err := json.Unmarshal(plainJSON, &env); err != nil {
		return fmt.Errorf("envelope: unmarshal wrapper: %w", err)
	}
	defer Zeroize(env.Data)

	if env.V != EnvelopeVersion {
		return fmt.Errorf("%w: got v=%d", ErrUnsupportedVersion, env.V)
	}
	if out != nil {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("envelope: unmarshal data: %w", err)
		}
	}
	return nil
}
