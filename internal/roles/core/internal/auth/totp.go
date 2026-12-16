// SPDX-License-Identifier: AGPL-3.0-only
// Pure Go stdlib RFC 6238 TOTP implementation (SHA-1, 6 digits, 30s period, ±1 step skew).
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPPeriodSeconds is the RFC 6238 time-step size (30 seconds).
	TOTPPeriodSeconds int64 = 30
	// TOTPDigits is the number of decimal digits in a TOTP code.
	TOTPDigits = 6
	// TOTPSecretBytes is the 160-bit random secret size recommended by RFC 4226 / RFC 6238.
	TOTPSecretBytes = 20
	// DefaultTOTPIssuer is the issuer label embedded in otpauth:// URIs.
	DefaultTOTPIssuer = "DuckDuck"
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit (20-byte) cryptographically random TOTP secret
// encoded as unpadded uppercase Base32.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate totp secret: %w", err)
	}
	return totpBase32.EncodeToString(buf), nil
}

// FormatOTPAuthURI formats a standard otpauth:// URI for authenticator apps:
// otpauth://totp/<issuer>:<email>?secret=<secret>&issuer=<issuer>&algorithm=SHA1&digits=6&period=30
func FormatOTPAuthURI(issuer, accountEmail, secret string) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = DefaultTOTPIssuer
	}
	email := strings.TrimSpace(accountEmail)
	normSecret := normalizeTOTPSecret(secret)
	label := url.PathEscape(iss) + ":" + url.PathEscape(email)
	return fmt.Sprintf(
		"otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		label,
		url.QueryEscape(normSecret),
		url.QueryEscape(iss),
		TOTPDigits,
		TOTPPeriodSeconds,
	)
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code for secret at timestamp at (30s period, SHA-1).
func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return "", fmt.Errorf("auth: totp timestamp must be non-negative")
	}
	step := uint64(unixSec / TOTPPeriodSeconds)
	return generateHOTPCode(key, step), nil
}

// VerifyTOTPCode validates a 6-digit RFC 6238 TOTP code against steps t-1, t, and t+1 (±30s skew)
// using constant-time comparison and rejecting any replay with step <= lastUsedStep.
func VerifyTOTPCode(secret, code string, at time.Time, lastUsedStep int64) (int64, bool) {
	normCode := strings.TrimSpace(code)
	if len(normCode) != TOTPDigits {
		return 0, false
	}
	for i := 0; i < len(normCode); i++ {
		if normCode[i] < '0' || normCode[i] > '9' {
			return 0, false
		}
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return 0, false
	}
	currentStep := unixSec / TOTPPeriodSeconds

	codeBytes := []byte(normCode)
	var matchedStep int64
	matched := false
	for delta := int64(-1); delta <= 1; delta++ {
		step := currentStep + delta
		if step < 0 {
			continue
		}
		cand := generateHOTPCode(key, uint64(step))
		if subtle.ConstantTimeCompare(codeBytes, []byte(cand)) == 1 {
			if step > lastUsedStep {
				matched = true
				matchedStep = step
			}
		}
	}
	if !matched {
		return 0, false
	}
	return matchedStep, true
}

func normalizeTOTPSecret(secret string) string {
	s := strings.ToUpper(strings.TrimSpace(secret))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.TrimRight(s, "=")
	return s
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	norm := normalizeTOTPSecret(secret)
	if norm == "" {
		return nil, fmt.Errorf("auth: empty totp secret")
	}
	key, err := totpBase32.DecodeString(norm)
	if err != nil {
		return nil, fmt.Errorf("auth: decode totp secret: %w", err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("auth: empty decoded totp key")
	}
	return key, nil
}

func generateHOTPCode(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1000000
	return fmt.Sprintf("%06d", otp)
}
