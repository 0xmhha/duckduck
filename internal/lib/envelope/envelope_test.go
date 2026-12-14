// SPDX-License-Identifier: AGPL-3.0-only

package envelope

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

type sampleMessage struct {
	MessageID string   `json:"message_id"`
	Role      string   `json:"role"`
	Content   string   `json:"content"`
	Tags      []string `json:"tags,omitempty"`
}

func TestEncryptDecryptRoundTripAndEnvelopeFormat(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK failed: %v", err)
	}
	defer Zeroize(dek)

	if len(dek) != DEKSize {
		t.Fatalf("expected DEK length %d, got %d", DEKSize, len(dek))
	}

	orig := sampleMessage{
		MessageID: "msg-001",
		Role:      "assistant",
		Content:   "안녕하세요! DuckDuck 보안 봉투 테스트입니다.",
		Tags:      []string{"D-C2", "model"},
	}

	ct1, err := EncryptBody("app.message", "workspace", "ws-1111", "rec-aaaa", dek, orig)
	if err != nil {
		t.Fatalf("EncryptBody failed: %v", err)
	}
	ct2, err := EncryptBody("app.message", "workspace", "ws-1111", "rec-aaaa", dek, orig)
	if err != nil {
		t.Fatalf("EncryptBody second call failed: %v", err)
	}
	// Fresh random 12-byte nonces must yield distinct ciphertexts for identical plaintexts.
	if bytes.Equal(ct1[:NonceSize], ct2[:NonceSize]) || bytes.Equal(ct1, ct2) {
		t.Fatalf("expected unique random nonce and ciphertext per encryption")
	}

	// Verify decrypted raw payload follows {"v":1,"data":...} (OD-169).
	aad, err := BuildBodyAAD("app.message", "workspace", "ws-1111", "rec-aaaa")
	if err != nil {
		t.Fatalf("BuildBodyAAD failed: %v", err)
	}
	if string(aad) != "dd-body-aad-v1|app.message|workspace|ws-1111|rec-aaaa" {
		t.Fatalf("unexpected AAD: %q", string(aad))
	}
	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	rawPlain, err := gcm.Open(nil, ct1[:NonceSize], ct1[NonceSize:], aad)
	if err != nil {
		t.Fatalf("raw GCM open failed: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rawPlain, &rawMap); err != nil {
		t.Fatalf("unmarshal raw wrapper failed: %v", err)
	}
	if rawMap["v"] != float64(1) {
		t.Fatalf("expected wrapper v=1, got %#v", rawMap["v"])
	}
	if _, ok := rawMap["data"]; !ok {
		t.Fatalf("expected wrapper data field")
	}

	var got sampleMessage
	if err := DecryptBody("app.message", "workspace", "ws-1111", "rec-aaaa", dek, ct1, &got); err != nil {
		t.Fatalf("DecryptBody failed: %v", err)
	}
	if got.MessageID != orig.MessageID || got.Role != orig.Role || got.Content != orig.Content || len(got.Tags) != len(orig.Tags) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, orig)
	}
}

func TestTamperAndCrossTenantAADSwapRejected(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK failed: %v", err)
	}
	otherDEK, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK failed: %v", err)
	}

	msg := sampleMessage{MessageID: "m-1", Role: "user", Content: "tenant A confidential data"}
	ct, err := EncryptBody("app.message", "workspace", "ws-tenant-A", "rec-1", dek, msg)
	if err != nil {
		t.Fatalf("EncryptBody failed: %v", err)
	}

	var out sampleMessage

	// 1. Cross-tenant copy attack (ws-tenant-A ciphertext transplanted into ws-tenant-B).
	if err := DecryptBody("app.message", "workspace", "ws-tenant-B", "rec-1", dek, ct, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("cross-tenant AAD swap must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 2. Cross-row copy attack (same workspace, different recordID).
	if err := DecryptBody("app.message", "workspace", "ws-tenant-A", "rec-2", dek, ct, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("cross-row AAD swap must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 3. Cross-table copy attack.
	if err := DecryptBody("app.memory_item", "workspace", "ws-tenant-A", "rec-1", dek, ct, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("cross-table AAD swap must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 4. Cross-scope copy attack.
	if err := DecryptBody("app.message", "account", "ws-tenant-A", "rec-1", dek, ct, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("cross-scope AAD swap must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 5. Wrong DEK.
	if err := DecryptBody("app.message", "workspace", "ws-tenant-A", "rec-1", otherDEK, ct, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("wrong DEK must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 6. Bit-flip tamper in ciphertext body.
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0x01
	if err := DecryptBody("app.message", "workspace", "ws-tenant-A", "rec-1", dek, tampered, &out); !errors.Is(err, ErrAADVerificationFailed) {
		t.Fatalf("tampered ciphertext must fail with ErrAADVerificationFailed, got %v", err)
	}

	// 7. Truncated ciphertext.
	if err := DecryptBody("app.message", "workspace", "ws-tenant-A", "rec-1", dek, ct[:10], &out); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("truncated ciphertext must fail with ErrInvalidCiphertext, got %v", err)
	}
}

func TestValidationFailClosed(t *testing.T) {
	dek, _ := GenerateDEK()

	if _, err := EncryptBody("app.message", "workspace", "ws-1", "rec-1", []byte("short"), "hi"); !errors.Is(err, ErrInvalidDEK) {
		t.Fatalf("expected ErrInvalidDEK, got %v", err)
	}
	if _, err := EncryptBody("", "workspace", "ws-1", "rec-1", dek, "hi"); !errors.Is(err, ErrInvalidAADParams) {
		t.Fatalf("expected ErrInvalidAADParams for empty table, got %v", err)
	}
	if _, err := EncryptBody("app.message", "workspace", "", "rec-1", dek, "hi"); !errors.Is(err, ErrInvalidAADParams) {
		t.Fatalf("expected ErrInvalidAADParams for empty workspace scopeID, got %v", err)
	}
	if _, err := EncryptBody("app.message", "workspace", "ws|inject", "rec-1", dek, "hi"); !errors.Is(err, ErrInvalidAADParams) {
		t.Fatalf("expected ErrInvalidAADParams for pipe injection, got %v", err)
	}

	// Installation scope may omit scopeID.
	ct, err := EncryptBody("inst.installation_config", "installation", "", "cfg-1", dek, map[string]string{"mode": "self_hosted"})
	if err != nil {
		t.Fatalf("installation scope without scopeID should succeed: %v", err)
	}
	var cfg map[string]string
	if err := DecryptBody("inst.installation_config", "installation", "", "cfg-1", dek, ct, &cfg); err != nil {
		t.Fatalf("decrypt installation config failed: %v", err)
	}
	if cfg["mode"] != "self_hosted" {
		t.Fatalf("unexpected decrypted config: %+v", cfg)
	}

	// Zeroize clears all bytes.
	buf := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	Zeroize(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("Zeroize left non-zero byte at index %d: %d", i, b)
		}
	}
}

// BenchmarkSpikeSP01_1000Messages measures Spike SP-01: full AES-256-GCM envelope
// encrypt + decrypt throughput for 1,000 realistic messages.
func BenchmarkSpikeSP01_1000Messages(b *testing.B) {
	const batchSize = 1000
	deks := make([][]byte, batchSize)
	msgs := make([]sampleMessage, batchSize)
	recordIDs := make([]string, batchSize)

	for i := 0; i < batchSize; i++ {
		dek, err := GenerateDEK()
		if err != nil {
			b.Fatalf("GenerateDEK: %v", err)
		}
		deks[i] = dek
		recordIDs[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		msgs[i] = sampleMessage{
			MessageID: recordIDs[i],
			Role:      "assistant",
			Content:   "DuckDuck SP-01 benchmark payload representing a realistic conversation turn with UTF-8 Korean 한글 text and structured tool metadata summary.",
			Tags:      []string{"D-C2", "model", "workspace"},
		}
	}

	ciphertexts := make([][]byte, batchSize)
	wsID := "11111111-1111-4111-8111-111111111111"

	b.Run("Encrypt1000", func(b *testing.B) {
		b.ReportAllocs()
		for n := 0; n < b.N; n++ {
			for i := 0; i < batchSize; i++ {
				ct, err := EncryptBody("app.message", "workspace", wsID, recordIDs[i], deks[i], msgs[i])
				if err != nil {
					b.Fatalf("EncryptBody: %v", err)
				}
				ciphertexts[i] = ct
			}
		}
	})

	// Pre-encrypt for pure decrypt benchmark.
	for i := 0; i < batchSize; i++ {
		ct, err := EncryptBody("app.message", "workspace", wsID, recordIDs[i], deks[i], msgs[i])
		if err != nil {
			b.Fatalf("EncryptBody setup: %v", err)
		}
		ciphertexts[i] = ct
	}

	b.Run("Decrypt1000", func(b *testing.B) {
		b.ReportAllocs()
		var out sampleMessage
		for n := 0; n < b.N; n++ {
			for i := 0; i < batchSize; i++ {
				if err := DecryptBody("app.message", "workspace", wsID, recordIDs[i], deks[i], ciphertexts[i], &out); err != nil {
					b.Fatalf("DecryptBody: %v", err)
				}
			}
		}
	})

	b.Run("RoundTrip1000", func(b *testing.B) {
		b.ReportAllocs()
		var out sampleMessage
		for n := 0; n < b.N; n++ {
			for i := 0; i < batchSize; i++ {
				ct, err := EncryptBody("app.message", "workspace", wsID, recordIDs[i], deks[i], msgs[i])
				if err != nil {
					b.Fatalf("EncryptBody: %v", err)
				}
				if err := DecryptBody("app.message", "workspace", wsID, recordIDs[i], deks[i], ct, &out); err != nil {
					b.Fatalf("DecryptBody: %v", err)
				}
			}
		}
	})
}
