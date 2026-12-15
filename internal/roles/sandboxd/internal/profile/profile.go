// SPDX-License-Identifier: AGPL-3.0-only
// Package profile implements DuckDuck's D-61 / E-81 Sandbox Profile Registry (F-501, F-503, F-540, F-612):
//   - 4 canonical M0 profiles: web_read, file_inspect, plugin_run, plugin_check
//   - 12 mandatory immutable fields with edition numbers & SHA-256 content hashes
//   - Fixed platform Tool-kind -> profile resolver (caller/model/plugin can never choose or loosen profile)
//   - Tighten-only overrides, manifest resource clamping, bounded self-host operator adjustments
//   - Strict @sha256: image digest pinning & host CPU architecture verification
package profile

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
)

// Canonical M0 profile names (F-501 D-61).
const (
	NameWebRead     = "web_read"
	NameFileInspect = "file_inspect"
	NamePluginRun   = "plugin_run"
	NamePluginCheck = "plugin_check"
)

// Canonical network modes (F-501: NEVER "direct", SR-16).
const (
	NetNone      = "none"
	NetProxyOnly = "proxy_only"
)

// Canonical credential kinds allowed in profiles (kind only — NEVER secret values).
const (
	CredNone               = "none"
	CredSecretDelegated    = "secret"
	CredPublisherTestAcct  = "publisher_test_account"
)

// Canonical behavior log levels.
const (
	LogLevelNetwork = "network"
	LogLevelFull    = "full"
)

// Canonical lifetime units (F-501 / F-504).
const (
	LifetimeToolCall = "tool_call"
	LifetimeFile     = "file"
	LifetimeRun      = "run"
	LifetimeCheck    = "check"
)

// Hard M0 sandbox lifetime & concurrency ceilings (F-503 / F-504 / M-07).
const (
	MaxSandboxLifetimeSec     = 30 * 60 // 30 minutes for all M0 profiles (F-504)
	WaitingApprovalMaxIdleSec = 15 * 60 // 15 minutes idle cap during waiting_approval (QA-06)
	DefaultWorkspaceConcCap   = 4       // Default per-workspace concurrent sandbox cap (M-07)
	MaxHostWorkspaceSharePct  = 25      // Suggested per-host workspace resource share cap (F-503)
)

// Default pinned worker image digests (replaceable at deploy time with valid @sha256: digests).
const (
	DefaultWebReadImage     = "ghcr.io/duckduck/sandbox-web-read@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	DefaultFileInspectImage = "ghcr.io/duckduck/sandbox-file-inspect@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	DefaultPluginRunImage   = "ghcr.io/duckduck/sandbox-plugin-base@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	DefaultPluginCheckImage = "ghcr.io/duckduck/sandbox-plugin-check@sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

var (
	ErrUnknownProfile     = errors.New("ERR_SANDBOX_UNKNOWN_PROFILE")
	ErrUnmappedToolKind   = errors.New("ERR_SANDBOX_UNMAPPED_TOOL_KIND")
	ErrProfileHashMismatch = errors.New("ERR_SANDBOX_PROFILE_HASH_MISMATCH")
	ErrInvalidOperatorCap = errors.New("ERR_SANDBOX_OPERATOR_LIMIT_OUT_OF_RANGE")
	ErrImmutableProfile   = errors.New("ERR_SANDBOX_IMMUTABLE_PROFILE_POLICY")
	ErrInvalidImageDigest = errors.New("ERR_SANDBOX_IMAGE_DIGEST_REQUIRED")
	ErrArchMismatch       = errors.New("ERR_SANDBOX_ARCH_MISMATCH")
	ErrImageSigInvalid    = errors.New("ERR_SANDBOX_IMAGE_SIGNATURE_INVALID")
)

// Spec is a complete 12-field immutable Sandbox Profile definition (F-501 / D-61).
// Notice by design (SR-46, F-501 MUST NOT 1) there are NO fields for host network,
// privileged mode, host bind mounts, device passthrough, or container-engine sockets.
type Spec struct {
	// 1. Name, immutable Edition, and canonical SHA-256 ContentHash.
	Name        string `json:"name"`
	Edition     int    `json:"edition"`
	ContentHash string `json:"content_hash"`
	// 2. Minimum isolation tier ("userspace_kernel" in prod; runc only via local dev opt-in).
	MinIsolationLevel string `json:"min_isolation_level"`
	// 3. Network mode ("none" | "proxy_only"; NEVER "direct").
	NetworkMode string `json:"network_mode"`
	// 4. Allowlist intersection layers & allowed HTTP methods.
	AllowlistLayers []string `json:"allowlist_layers"`
	AllowedMethods  []string `json:"allowed_methods,omitempty"`
	// 5. Resource caps (CPU, MemoryMB, TmpfsMB, MaxPIDs, MaxOpenFiles).
	Limits rpc.SandboxResourceLimits `json:"limits"`
	// 6. Time caps (op timeout in Limits.OpTimeoutSec + overall sandbox lifetime).
	MaxSandboxSec int `json:"max_sandbox_sec"`
	// 7. Lifetime unit ("tool_call" | "file" | "run" | "check").
	LifetimeUnit string `json:"lifetime_unit"`
	// 8. Allowed credential kinds (kind names only — NEVER credential values).
	AllowedCredentials []string `json:"allowed_credentials"`
	// 9. Screen relay / takeover capability (always false in M0, OD-112).
	ScreenRelayAllowed bool `json:"screen_relay_allowed"`
	// 10. Allowed export envelope kinds (F-550).
	AllowedExports []string `json:"allowed_exports"`
	// 11. Behavior log collection level ("network" | "full").
	BehaviorLogLevel string `json:"behavior_log_level"`
	// 12. Pinned image digest (@sha256:...).
	ImageDigest string `json:"image_digest"`

	// Internal immutable invariants (file_inspect & plugin_check cannot be weakened by operator config).
	ImmutableSecurity bool `json:"immutable_security"`
}

// Registry holds the platform-managed D-61 Sandbox Profile catalog with integrity verification.
type Registry struct {
	mu       sync.RWMutex
	profiles map[string]Spec
}

// NewDefaultRegistry creates the canonical M0 4-profile registry (F-501).
func NewDefaultRegistry(imageOverrides map[string]string) (*Registry, error) {
	defaults := []Spec{
		{
			Name:               NameWebRead,
			Edition:            1,
			MinIsolationLevel:  "userspace_kernel",
			NetworkMode:        NetProxyOnly,
			AllowlistLayers:    []string{"platform", "workspace", "agent", "plugin"},
			AllowedMethods:     []string{"GET", "HEAD"},
			Limits:             rpc.SandboxResourceLimits{CPUs: 1.0, MemoryMB: 2048, TmpfsMB: 256, MaxPIDs: 256, MaxOpenFiles: 1024, OpTimeoutSec: 30},
			MaxSandboxSec:      10 * 60,
			LifetimeUnit:       LifetimeToolCall,
			AllowedCredentials: []string{CredNone},
			ScreenRelayAllowed: false,
			AllowedExports:     []string{"text", "structured", "verdict", "behavior_log"},
			BehaviorLogLevel:   LogLevelNetwork,
			ImageDigest:        DefaultWebReadImage,
			ImmutableSecurity:  false,
		},
		{
			Name:               NameFileInspect,
			Edition:            1,
			MinIsolationLevel:  "userspace_kernel",
			NetworkMode:        NetNone,
			AllowlistLayers:    nil,
			AllowedMethods:     nil,
			Limits:             rpc.SandboxResourceLimits{CPUs: 1.0, MemoryMB: 1024, TmpfsMB: 512, MaxPIDs: 64, MaxOpenFiles: 512, OpTimeoutSec: 60},
			MaxSandboxSec:      60,
			LifetimeUnit:       LifetimeFile,
			AllowedCredentials: []string{CredNone},
			ScreenRelayAllowed: false,
			AllowedExports:     []string{"text", "verdict", "behavior_log"},
			BehaviorLogLevel:   LogLevelFull,
			ImageDigest:        DefaultFileInspectImage,
			ImmutableSecurity:  true,
		},
		{
			Name:               NamePluginRun,
			Edition:            1,
			MinIsolationLevel:  "userspace_kernel",
			NetworkMode:        NetProxyOnly, // downgraded to NetNone whenever permissions.network is empty
			AllowlistLayers:    []string{"platform", "workspace", "agent", "plugin"},
			AllowedMethods:     []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"},
			Limits:             rpc.SandboxResourceLimits{CPUs: 1.0, MemoryMB: 512, TmpfsMB: 256, MaxPIDs: 128, MaxOpenFiles: 512, OpTimeoutSec: 30},
			MaxSandboxSec:      MaxSandboxLifetimeSec,
			LifetimeUnit:       LifetimeRun,
			AllowedCredentials: []string{CredSecretDelegated},
			ScreenRelayAllowed: false,
			AllowedExports:     []string{"text", "structured", "verdict", "behavior_log"},
			BehaviorLogLevel:   LogLevelNetwork,
			ImageDigest:        DefaultPluginRunImage,
			ImmutableSecurity:  false,
		},
		{
			Name:               NamePluginCheck,
			Edition:            1,
			MinIsolationLevel:  "userspace_kernel",
			NetworkMode:        NetProxyOnly,
			AllowlistLayers:    []string{"platform", "plugin_manifest"},
			AllowedMethods:     []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"},
			Limits:             rpc.SandboxResourceLimits{CPUs: 1.0, MemoryMB: 512, TmpfsMB: 256, MaxPIDs: 128, MaxOpenFiles: 512, OpTimeoutSec: 600},
			MaxSandboxSec:      10 * 60,
			LifetimeUnit:       LifetimeCheck,
			AllowedCredentials: []string{CredPublisherTestAcct},
			ScreenRelayAllowed: false,
			AllowedExports:     []string{"verdict", "behavior_log"},
			BehaviorLogLevel:   LogLevelFull,
			ImageDigest:        DefaultPluginCheckImage,
			ImmutableSecurity:  true,
		},
	}

	r := &Registry{profiles: make(map[string]Spec, len(defaults))}
	for _, p := range defaults {
		if ov, ok := imageOverrides[p.Name]; ok && strings.TrimSpace(ov) != "" {
			if err := ValidateImageDigest(ov, "", nil); err != nil {
				return nil, fmt.Errorf("profile %s override image: %w", p.Name, err)
			}
			p.ImageDigest = strings.TrimSpace(ov)
		}
		h, err := ComputeHash(p)
		if err != nil {
			return nil, err
		}
		p.ContentHash = h
		r.profiles[p.Name] = p
	}
	return r, nil
}

// ComputeHash computes a canonical SHA-256 hash over all immutable fields of a profile (excluding ContentHash).
func ComputeHash(p Spec) (string, error) {
	cp := p
	cp.ContentHash = ""
	h, _, err := canonicaljson.HashV1(cp)
	return h, err
}

// Get retrieves and integrity-verifies a registered profile by name (fail-closed on unknown or hash mismatch).
func (r *Registry) Get(name string) (Spec, error) {
	r.mu.RLock()
	p, ok := r.profiles[strings.TrimSpace(name)]
	r.mu.RUnlock()
	if !ok {
		return Spec{}, fmt.Errorf("%w: %q", ErrUnknownProfile, name)
	}
	expected, err := ComputeHash(p)
	if err != nil || expected != p.ContentHash {
		return Spec{}, fmt.Errorf("%w: profile %q", ErrProfileHashMismatch, name)
	}
	return cloneSpec(p), nil
}

// Digests returns deterministic summaries of all registered profiles for SandboxStatusResp.
func (r *Registry) Digests() []rpc.SandboxProfileDigest {
	r.mu.RLock()
	defer r.mu.RUnlock()
	order := []string{NameWebRead, NameFileInspect, NamePluginRun, NamePluginCheck}
	out := make([]rpc.SandboxProfileDigest, 0, len(order))
	for _, name := range order {
		if p, ok := r.profiles[name]; ok {
			out = append(out, rpc.SandboxProfileDigest{
				Name:        p.Name,
				Edition:     p.Edition,
				ContentHash: p.ContentHash,
				Network:     p.NetworkMode,
				ImageDigest: p.ImageDigest,
			})
		}
	}
	return out
}

// ResolveForToolKind maps a platform tool/operation kind to its fixed D-61 profile (F-501 MUST 2).
// Callers, agents, Models, and Plugins CANNOT pick an arbitrary profile.
func (r *Registry) ResolveForToolKind(toolKind string) (Spec, error) {
	switch strings.ToLower(strings.TrimSpace(toolKind)) {
	case "web_read", "browser_read":
		return r.Get(NameWebRead)
	case "file_inspect":
		return r.Get(NameFileInspect)
	case "container_plugin", "mcp_exec", "plugin_run":
		return r.Get(NamePluginRun)
	case "plugin_check":
		return r.Get(NamePluginCheck)
	default:
		return Spec{}, fmt.Errorf("%w: %q", ErrUnmappedToolKind, toolKind)
	}
}

// TightenLimits enforces F-501 MUST 3 & 4: callers or plugin manifests may ONLY tighten (lower)
// resource caps below the profile ceiling. Any attempted loosening is discarded and flagged via clamped=true.
func TightenLimits(ceiling rpc.SandboxResourceLimits, requested *rpc.SandboxResourceLimits) (effective rpc.SandboxResourceLimits, clamped bool) {
	effective = ceiling
	if requested == nil {
		return effective, false
	}
	if requested.CPUs > 0 {
		if requested.CPUs <= ceiling.CPUs {
			effective.CPUs = requested.CPUs
		} else {
			clamped = true
		}
	}
	if requested.MemoryMB > 0 {
		if requested.MemoryMB <= ceiling.MemoryMB {
			effective.MemoryMB = requested.MemoryMB
		} else {
			clamped = true
		}
	}
	if requested.TmpfsMB > 0 {
		if requested.TmpfsMB <= ceiling.TmpfsMB {
			effective.TmpfsMB = requested.TmpfsMB
		} else {
			clamped = true
		}
	}
	if requested.MaxPIDs > 0 {
		if requested.MaxPIDs <= ceiling.MaxPIDs {
			effective.MaxPIDs = requested.MaxPIDs
		} else {
			clamped = true
		}
	}
	if requested.MaxOpenFiles > 0 {
		if requested.MaxOpenFiles <= ceiling.MaxOpenFiles {
			effective.MaxOpenFiles = requested.MaxOpenFiles
		} else {
			clamped = true
		}
	}
	if requested.OpTimeoutSec > 0 {
		if requested.OpTimeoutSec <= ceiling.OpTimeoutSec {
			effective.OpTimeoutSec = requested.OpTimeoutSec
		} else {
			clamped = true
		}
	}
	return effective, clamped
}

// ApplyOperatorLimits updates bounded resource limits on a mutable profile (F-501 MUST 6, MUST NOT 4),
// bumping Edition and recomputing SHA-256 ContentHash.
// Never weakens file_inspect or plugin_check security invariants or exceeds hard operator bounds.
func (r *Registry) ApplyOperatorLimits(name string, req rpc.SandboxResourceLimits) (Spec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	p, ok := r.profiles[strings.TrimSpace(name)]
	if !ok {
		return Spec{}, fmt.Errorf("%w: %q", ErrUnknownProfile, name)
	}
	if p.ImmutableSecurity {
		// Operator may ONLY tighten (lower) limits on immutable profiles, NEVER raise them above platform baseline!
		if (req.CPUs > 0 && req.CPUs > p.Limits.CPUs) ||
			(req.MemoryMB > 0 && req.MemoryMB > p.Limits.MemoryMB) ||
			(req.TmpfsMB > 0 && req.TmpfsMB > p.Limits.TmpfsMB) ||
			(req.MaxPIDs > 0 && req.MaxPIDs > p.Limits.MaxPIDs) ||
			(req.OpTimeoutSec > 0 && req.OpTimeoutSec > p.Limits.OpTimeoutSec) {
			return Spec{}, fmt.Errorf("%w: cannot loosen limits on %q", ErrImmutableProfile, name)
		}
	}

	// Hard self-host operator bounds (prevents unbounded resource exhaustion).
	next := p.Limits
	if req.CPUs > 0 {
		if req.CPUs < 0.25 || req.CPUs > 4.0 {
			return Spec{}, fmt.Errorf("%w: cpus %.2f outside [0.25, 4.0]", ErrInvalidOperatorCap, req.CPUs)
		}
		next.CPUs = req.CPUs
	}
	if req.MemoryMB > 0 {
		if req.MemoryMB < 64 || req.MemoryMB > 4096 {
			return Spec{}, fmt.Errorf("%w: memory_mb %d outside [64, 4096]", ErrInvalidOperatorCap, req.MemoryMB)
		}
		next.MemoryMB = req.MemoryMB
	}
	if req.TmpfsMB > 0 {
		if req.TmpfsMB < 16 || req.TmpfsMB > 1024 {
			return Spec{}, fmt.Errorf("%w: tmpfs_mb %d outside [16, 1024]", ErrInvalidOperatorCap, req.TmpfsMB)
		}
		next.TmpfsMB = req.TmpfsMB
	}
	if req.MaxPIDs > 0 {
		if req.MaxPIDs < 16 || req.MaxPIDs > 512 {
			return Spec{}, fmt.Errorf("%w: max_pids %d outside [16, 512]", ErrInvalidOperatorCap, req.MaxPIDs)
		}
		next.MaxPIDs = req.MaxPIDs
	}
	if req.MaxOpenFiles > 0 {
		if req.MaxOpenFiles < 64 || req.MaxOpenFiles > 4096 {
			return Spec{}, fmt.Errorf("%w: max_open_files %d outside [64, 4096]", ErrInvalidOperatorCap, req.MaxOpenFiles)
		}
		next.MaxOpenFiles = req.MaxOpenFiles
	}
	if req.OpTimeoutSec > 0 {
		if req.OpTimeoutSec < 5 || req.OpTimeoutSec > 600 {
			return Spec{}, fmt.Errorf("%w: op_timeout_sec %d outside [5, 600]", ErrInvalidOperatorCap, req.OpTimeoutSec)
		}
		next.OpTimeoutSec = req.OpTimeoutSec
	}

	p.Limits = next
	p.Edition++
	h, err := ComputeHash(p)
	if err != nil {
		return Spec{}, err
	}
	p.ContentHash = h
	r.profiles[p.Name] = p
	return cloneSpec(p), nil
}

// ValidateImageDigest strictly enforces F-503 / F-540 / F-612 digest pinning (@sha256:<64-hex>),
// host CPU architecture compatibility, and optional Ed25519 image signature verification.
func ValidateImageDigest(image, targetArch string, verifyPubKey ed25519.PublicKey, sigHexOpt ...string) error {
	img := strings.TrimSpace(image)
	if img == "" {
		return fmt.Errorf("%w: empty image reference", ErrInvalidImageDigest)
	}
	if strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n;|&$`'\"\\") {
		return fmt.Errorf("%w: invalid characters in image reference", ErrInvalidImageDigest)
	}
	at := strings.LastIndex(img, "@sha256:")
	if at <= 0 {
		return fmt.Errorf("%w: image %q must be pinned with @sha256:<64-hex> (mutable tags forbidden)", ErrInvalidImageDigest, img)
	}
	digestHex := img[at+len("@sha256:"):]
	if len(digestHex) != 64 {
		return fmt.Errorf("%w: sha256 digest must be 64 hex chars, got %d", ErrInvalidImageDigest, len(digestHex))
	}
	for i := 0; i < len(digestHex); i++ {
		c := digestHex[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: digest must be lowercase hex", ErrInvalidImageDigest)
		}
	}

	if arch := normalizeArch(targetArch); arch != "" {
		hostArch := normalizeArch(goruntime.GOARCH)
		if hostArch != "" && arch != hostArch {
			return fmt.Errorf("%w: plugin image targets %s but host is %s (F-612 MUST 9)", ErrArchMismatch, arch, hostArch)
		}
	}

	if len(verifyPubKey) == ed25519.PublicKeySize {
		sigHex := ""
		if len(sigHexOpt) > 0 {
			sigHex = strings.TrimSpace(sigHexOpt[0])
		}
		sig, err := hex.DecodeString(sigHex)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(verifyPubKey, []byte(img), sig) {
			return fmt.Errorf("%w: image %q failed Ed25519 signature check", ErrImageSigInvalid, img)
		}
	}
	return nil
}

// ExtractDigest extracts the "sha256:<64-hex>" portion of a validated pinned image reference.
func ExtractDigest(image string) string {
	at := strings.LastIndex(strings.TrimSpace(image), "@sha256:")
	if at <= 0 {
		return ""
	}
	return strings.TrimSpace(image)[at+1:]
}

func normalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64", "x64":
		return "x86_64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func cloneSpec(p Spec) Spec {
	p.AllowlistLayers = slices.Clone(p.AllowlistLayers)
	p.AllowedMethods = slices.Clone(p.AllowedMethods)
	p.AllowedCredentials = slices.Clone(p.AllowedCredentials)
	p.AllowedExports = slices.Clone(p.AllowedExports)
	return p
}
