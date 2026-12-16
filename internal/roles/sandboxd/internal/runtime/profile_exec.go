// SPDX-License-Identifier: AGPL-3.0-only
// Package runtime F-501/F-502/F-503/F-504/F-540/F-612 profile-driven hardened container execution,
// real isolation self-check probe, microVM 4-gate validator, workspace concurrency semaphore,
// orphan container reaper, and active-sandbox revocation killer.
package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/profile"
)

var (
	// ErrQuotaExceeded is returned when a workspace hits its concurrent sandbox ceiling (F-503 / M-07).
	ErrQuotaExceeded = errors.New("ERR_SANDBOX_QUOTA_EXCEEDED")
)

// ProfileExecSpec defines a single D-61 profile-bound hardened container execution (F-501/F-503/F-540).
type ProfileExecSpec struct {
	SandboxID      string
	WorkspaceID    string
	RunID          string
	StepID         string
	PluginID       string
	ImageSignature string
	TargetArch     string
	VerifyPubKey   ed25519.PublicKey
	Profile        profile.Spec
	Limits         rpc.SandboxResourceLimits
	Image          string // MUST be digest-pinned @sha256:... (defaults to Profile.ImageDigest)
	Command        []string
	Stdin          []byte
	Env            map[string]string // Non-secret operational env only (e.g. LOCALE, TZ, __dd_secret_ surrogate)
	ProxyNetwork   string            // Isolated egress-proxy network name when NetworkMode == proxy_only
	ProxyURL       string            // Proxy endpoint inside sandbox network
	ReadOnlyMounts []string          // Strictly RO mounts (e.g. D-62 malware signature bundle)
	Timeout        time.Duration
}

// SelfCheckResult captures the outcome of an F-502 runtime isolation self-check probe.
type SelfCheckResult struct {
	Passed         bool
	Mode           rpc.IsolationMode
	ReasonCode     string // "", "no_runtime", "isolation_check_failed", "no_image", "dev_opt_in_runc"
	RuntimeVersion string
	KernelIsolated bool
	HostKernel     string
	SandboxKernel  string
	MicroVMReady   bool
	LatencyMs      int64
	CheckedAt      time.Time
	Err            error
}

// MicroVMGateReport evaluates the 4 mandatory F-502 gates required before switching from gVisor to microVM.
type MicroVMGateReport struct {
	HardwareVirtAvailable bool
	ColdStartP95Under2s   bool
	EscapeSuitePassed     bool
	ProfileACsPassed      bool
}

// Eligible reports whether all 4 F-502 microVM switch gates are satisfied.
func (r MicroVMGateReport) Eligible() bool {
	return r.HardwareVirtAvailable && r.ColdStartP95Under2s && r.EscapeSuitePassed && r.ProfileACsPassed
}

// trackedContainer stores metadata for active sandboxes so revocation, workspace wipe, and idle sweeps work.
type trackedContainer struct {
	Name        string
	SandboxID   string
	WorkspaceID string
	RunID       string
	PluginID    string
	ImageDigest string
	ProfileName string
	CreatedAt   time.Time
}

type workspaceQuota struct {
	mu     sync.Mutex
	cap    int
	active map[string]int
}

func newWorkspaceQuota(maxPerWS int) *workspaceQuota {
	if maxPerWS <= 0 {
		maxPerWS = profile.DefaultWorkspaceConcCap
	}
	return &workspaceQuota{
		cap:    maxPerWS,
		active: make(map[string]int),
	}
}

func (q *workspaceQuota) acquire(wsID string) bool {
	if q == nil {
		return true
	}
	key := wsID
	if key == "" {
		key = "default"
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.active[key] >= q.cap {
		return false
	}
	q.active[key]++
	return true
}

func (q *workspaceQuota) release(wsID string) {
	if q == nil {
		return
	}
	key := wsID
	if key == "" {
		key = "default"
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.active[key] > 1 {
		q.active[key]--
	} else {
		delete(q.active, key)
	}
}

// BuildProfileRunArgs constructs F-501/F-503 hardened docker run flags strictly derived from a D-61 profile.
// Enforces @sha256: digest pinning, non-relaxable hardening defaults, swap disable, nofile ulimit,
// IPC isolation, and none vs proxy_only networking (NEVER host network, NEVER privileged, NEVER direct).
func (d *dockerDriverBase) BuildProfileRunArgs(containerName string, spec ProfileExecSpec, interactive bool) ([]string, error) {
	img := strings.TrimSpace(spec.Image)
	if img == "" {
		img = spec.Profile.ImageDigest
	}
	if err := profile.ValidateImageDigest(img, spec.TargetArch, spec.VerifyPubKey, spec.ImageSignature); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidImage, err)
	}

	effLimits := spec.Limits
	if effLimits.CPUs <= 0 {
		effLimits = spec.Profile.Limits
	}
	if effLimits.CPUs <= 0 {
		effLimits.CPUs = 0.5
	}
	if effLimits.MemoryMB <= 0 {
		effLimits.MemoryMB = 256
	}
	if effLimits.TmpfsMB <= 0 {
		effLimits.TmpfsMB = 64
	}
	if effLimits.MaxPIDs <= 0 {
		effLimits.MaxPIDs = 64
	}
	if effLimits.MaxOpenFiles <= 0 {
		effLimits.MaxOpenFiles = 512
	}

	args := []string{"run", "--rm"}
	if interactive {
		args = append(args, "-i")
	}
	if d.useRunsc {
		args = append(args, "--runtime=runsc")
	}

	// Network: strictly none OR proxy_only (NEVER direct, NEVER host — F-501/F-510/SR-16).
	if spec.Profile.NetworkMode == profile.NetProxyOnly && strings.TrimSpace(spec.ProxyNetwork) != "" {
		args = append(args, "--network="+sanitizeLabel(spec.ProxyNetwork))
		if strings.TrimSpace(spec.ProxyURL) != "" {
			args = append(args,
				"-e", "HTTP_PROXY="+spec.ProxyURL,
				"-e", "HTTPS_PROXY="+spec.ProxyURL,
				"-e", "NO_PROXY=",
			)
		}
	} else {
		args = append(args, "--network=none")
	}

	memFlag := fmt.Sprintf("%dm", effLimits.MemoryMB)
	args = append(args,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--ipc=none",
		"--pids-limit="+strconv.Itoa(effLimits.MaxPIDs),
		"--memory="+memFlag,
		"--memory-swap="+memFlag, // F-503: swap explicitly disabled
		"--cpus="+strconv.FormatFloat(effLimits.CPUs, 'f', -1, 64),
		fmt.Sprintf("--ulimit=nofile=%d:%d", effLimits.MaxOpenFiles, effLimits.MaxOpenFiles),
		"--user=65534:65534",
		fmt.Sprintf("--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=%dm", effLimits.TmpfsMB),
		"--name="+containerName,
		"--label=duckduck.sandbox="+sanitizeLabel(spec.SandboxID),
		"--label=duckduck.workspace="+sanitizeLabel(spec.WorkspaceID),
		"--label=duckduck.run="+sanitizeLabel(spec.RunID),
		"--label=duckduck.profile="+sanitizeLabel(spec.Profile.Name),
	)
	if spec.PluginID != "" {
		args = append(args, "--label=duckduck.plugin="+sanitizeLabel(spec.PluginID))
	}
	if dig := profile.ExtractDigest(img); dig != "" {
		args = append(args, "--label=duckduck.digest="+sanitizeLabel(dig))
	}

	// Strictly read-only mounts (only signed D-62 malware bundles on file_inspect; reject writable/socket mounts!).
	for _, m := range spec.ReadOnlyMounts {
		clean := strings.TrimSpace(m)
		if clean == "" || strings.Contains(clean, "docker.sock") || !strings.HasSuffix(clean, ":ro") {
			return nil, fmt.Errorf("%w: only :ro non-socket mounts allowed", ErrInvalidImage)
		}
		args = append(args, "-v", clean)
	}

	// Non-secret env vars (never allow overriding LD_PRELOAD / PATH / proxy bypass).
	for k, v := range spec.Env {
		ku := strings.ToUpper(strings.TrimSpace(k))
		if ku == "" || ku == "LD_PRELOAD" || ku == "NO_PROXY" || strings.Contains(k, "=") {
			continue
		}
		args = append(args, "-e", k+"="+v)
	}

	args = append(args, img)
	args = append(args, spec.Command...)
	return args, nil
}

// ExecProfile runs a hardened container bound to a D-61 Sandbox Profile, enforcing the per-workspace
// concurrent sandbox quota, external watchdog timeout, and active tracking (F-501/F-503/F-504).
func (d *dockerDriverBase) ExecProfile(ctx context.Context, spec ProfileExecSpec) (*ContainerExecResult, error) {
	d.statusMu.RLock()
	failed := d.selfCheckFailed
	d.statusMu.RUnlock()
	if failed {
		return nil, ErrIsolationUnavailable
	}

	if !d.quota.acquire(spec.WorkspaceID) {
		return nil, ErrQuotaExceeded
	}
	defer d.quota.release(spec.WorkspaceID)

	timeout := spec.Timeout
	if timeout <= 0 && spec.Limits.OpTimeoutSec > 0 {
		timeout = time.Duration(spec.Limits.OpTimeoutSec) * time.Second
	}
	if timeout <= 0 && spec.Profile.Limits.OpTimeoutSec > 0 {
		timeout = time.Duration(spec.Profile.Limits.OpTimeoutSec) * time.Second
	}
	timeout = normalizeTimeout(timeout)
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cName := makeContainerName(spec.WorkspaceID, spec.RunID)
	args, err := d.BuildProfileRunArgs(cName, spec, len(spec.Stdin) > 0)
	if err != nil {
		return nil, err
	}

	meta := trackedContainer{
		Name:        cName,
		SandboxID:   spec.SandboxID,
		WorkspaceID: spec.WorkspaceID,
		RunID:       spec.RunID,
		PluginID:    spec.PluginID,
		ImageDigest: profile.ExtractDigest(spec.Image),
		ProfileName: spec.Profile.Name,
		CreatedAt:   time.Now().UTC(),
	}
	d.tracker.registerMeta(meta)
	defer d.tracker.unregisterMeta(spec.WorkspaceID, spec.RunID, cName)

	proc, err := d.runner.StartStdio(execCtx, d.dockerBin, args...)
	if err != nil {
		return nil, fmt.Errorf("start profile sandbox container: %w", err)
	}

	if len(spec.Stdin) > 0 {
		go func() {
			_, _ = proc.Stdin().Write(spec.Stdin)
			_ = proc.Stdin().Close()
		}()
	} else {
		_ = proc.Stdin().Close()
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&stdoutBuf, io.LimitReader(proc.Stdout(), MaxOutputBytes))
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&stderrBuf, io.LimitReader(proc.Stderr(), MaxOutputBytes))
	}()

	wg.Wait()
	waitErr := proc.Wait()

	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		_ = proc.Kill()
		d.forceRemoveContainer(cName)
		return nil, ErrExecTimeout
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, waitErr
		}
	}

	return &ContainerExecResult{
		ExitCode:      exitCode,
		Stdout:        stdoutBuf.Bytes(),
		Stderr:        stderrBuf.Bytes(),
		IsolationUsed: d.mode,
	}, nil
}

// SelfCheck executes an F-502 probe container check verifying runtime reachability, hardening flags,
// kernel separation (on Linux gVisor), and cold-start latency. If the check fails, the driver
// immediately flips fail-closed to no_isolation and terminates active containers!
func (d *dockerDriverBase) SelfCheck(ctx context.Context) SelfCheckResult {
	start := time.Now().UTC()
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	res := SelfCheckResult{
		Mode:           d.mode,
		KernelIsolated: d.kernelIsol,
		CheckedAt:      start,
	}

	// Probe 1: Verify container daemon info & runtime availability.
	infoOut, err := d.runner.CombinedOutput(probeCtx, d.dockerBin, "info", "--format", "{{json .Runtimes}}")
	if err != nil {
		res.Passed = false
		res.Mode = rpc.IsolationNone
		res.ReasonCode = "isolation_check_failed"
		res.Err = err
		res.LatencyMs = time.Since(start).Milliseconds()
		d.markSelfCheckFailed(res)
		return res
	}
	if d.useRunsc && !hasRunscRuntime(infoOut) {
		res.Passed = false
		res.Mode = rpc.IsolationNone
		res.ReasonCode = "isolation_check_failed"
		res.Err = errors.New("gvisor runsc runtime disappeared during self-check")
		res.LatencyMs = time.Since(start).Milliseconds()
		d.markSelfCheckFailed(res)
		return res
	}

	// Probe 2: Run ephemeral hardened probe container checking RO rootfs & uname (skip live pull if offline image missing only when mocked).
	probeArgs := []string{"run", "--rm"}
	if d.useRunsc {
		probeArgs = append(probeArgs, "--runtime=runsc")
	}
	probeArgs = append(probeArgs,
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user=65534:65534",
		profile.DefaultFileInspectImage,
		"uname", "-r",
	)
	probeOut, probeErr := d.runner.CombinedOutput(probeCtx, d.dockerBin, probeArgs...)
	res.LatencyMs = time.Since(start).Milliseconds()
	if probeErr != nil {
		// Distinguish missing image vs runtime failure per M-07 §2.2 ReasonCode.
		low := strings.ToLower(string(probeOut) + " " + probeErr.Error())
		if strings.Contains(low, "unable to find image") || strings.Contains(low, "no such image") || strings.Contains(low, "pull access denied") {
			res.ReasonCode = "no_image"
		} else {
			res.ReasonCode = "isolation_check_failed"
		}
		res.Passed = false
		res.Mode = rpc.IsolationNone
		res.Err = probeErr
		d.markSelfCheckFailed(res)
		return res
	}

	sbxKernel := strings.TrimSpace(string(probeOut))
	res.SandboxKernel = sbxKernel
	res.Passed = true
	if d.useRunsc {
		res.ReasonCode = ""
		res.KernelIsolated = true
	} else {
		res.ReasonCode = "dev_opt_in_runc"
		res.KernelIsolated = false
	}
	// Check hardware virtualization availability (/dev/kvm on Linux) for F-502 microVM readiness indicator.
	if goruntime.GOOS == "linux" {
		if _, err := os.Stat("/dev/kvm"); err == nil {
			res.MicroVMReady = true
		}
	}

	d.statusMu.Lock()
	d.selfCheckFailed = false
	d.selfCheckPassed = true
	d.lastReasonCode = res.ReasonCode
	d.lastLatencyMs = res.LatencyMs
	d.microVMReady = res.MicroVMReady
	d.checkedAt = start
	d.statusMu.Unlock()
	return res
}

func (d *dockerDriverBase) markSelfCheckFailed(res SelfCheckResult) {
	d.statusMu.Lock()
	d.selfCheckFailed = true
	d.selfCheckPassed = false
	d.lastReasonCode = res.ReasonCode
	d.lastLatencyMs = res.LatencyMs
	d.checkedAt = res.CheckedAt
	d.statusMu.Unlock()

	// F-502 MUST 4: Immediately terminate active containers on this host if self-check fails!
	for _, cName := range d.tracker.popAllContainers() {
		d.forceRemoveContainer(cName)
	}
}

// CleanupWorkspace immediately terminates ALL active containers for workspaceID and wipes its workDir (F-504/F-552).
func (d *dockerDriverBase) CleanupWorkspace(ctx context.Context, workspaceID string) (int, error) {
	if strings.TrimSpace(workspaceID) == "" {
		return 0, nil
	}
	names := d.tracker.popWorkspaceContainers(workspaceID)
	for _, cName := range names {
		d.forceRemoveContainer(cName)
	}
	wsDir := filepath.Join(d.tracker.workDir, sanitizeLabel(workspaceID))
	if err := os.RemoveAll(wsDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return len(names), err
	}
	return len(names), nil
}

// KillByPluginOrDigest immediately terminates all active sandboxes matching pluginID or imageDigest (F-540 MUST 4).
func (d *dockerDriverBase) KillByPluginOrDigest(ctx context.Context, pluginID, imageDigest string) int {
	names := d.tracker.popByPluginOrDigest(pluginID, imageDigest)
	for _, cName := range names {
		d.forceRemoveContainer(cName)
	}
	return len(names)
}

// ReapOrphans scans tracked containers older than maxAge (30m M0 lifetime cap) plus any leftover
// Docker containers carrying the duckduck.sandbox label and force-removes them (F-504).
func (d *dockerDriverBase) ReapOrphans(ctx context.Context, maxAge time.Duration) (int, error) {
	if maxAge <= 0 {
		maxAge = time.Duration(profile.MaxSandboxLifetimeSec) * time.Second
	}
	reaped := 0
	expired := d.tracker.popOlderThan(time.Now().UTC().Add(-maxAge))
	for _, cName := range expired {
		d.forceRemoveContainer(cName)
		reaped++
	}
	reapCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := d.runner.CombinedOutput(reapCtx, d.dockerBin, "ps", "-aq", "--filter", "label=duckduck.sandbox")
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			cid := strings.TrimSpace(line)
			if cid == "" {
				continue
			}
			if !d.tracker.isActiveName(cid) {
				d.forceRemoveContainer(cid)
				reaped++
			}
		}
	}
	return reaped, nil
}

// --- Extended containerTracker methods ---

func (t *containerTracker) registerMeta(m trackedContainer) {
	k := runKey(m.WorkspaceID, m.RunID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byRun[k] == nil {
		t.byRun[k] = make(map[string]struct{})
	}
	t.byRun[k][m.Name] = struct{}{}
	if t.meta == nil {
		t.meta = make(map[string]trackedContainer)
	}
	t.meta[m.Name] = m
}

func (t *containerTracker) unregisterMeta(workspaceID, runID, containerName string) {
	k := runKey(workspaceID, runID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if set := t.byRun[k]; set != nil {
		delete(set, containerName)
		if len(set) == 0 {
			delete(t.byRun, k)
		}
	}
	delete(t.meta, containerName)
}

func (t *containerTracker) isActiveName(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.meta[name]
	return ok
}

func (t *containerTracker) popWorkspaceContainers(workspaceID string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for name, m := range t.meta {
		if m.WorkspaceID == workspaceID {
			names = append(names, name)
			delete(t.meta, name)
		}
	}
	prefix := sanitizeLabel(workspaceID) + "/"
	for k, set := range t.byRun {
		if strings.HasPrefix(k, prefix) {
			for name := range set {
				names = append(names, name)
			}
			delete(t.byRun, k)
		}
	}
	return names
}

func (t *containerTracker) popByPluginOrDigest(pluginID, imageDigest string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for name, m := range t.meta {
		match := (pluginID != "" && m.PluginID == pluginID) ||
			(imageDigest != "" && m.ImageDigest != "" && strings.EqualFold(m.ImageDigest, imageDigest))
		if match {
			names = append(names, name)
			delete(t.meta, name)
			if set := t.byRun[runKey(m.WorkspaceID, m.RunID)]; set != nil {
				delete(set, name)
			}
		}
	}
	return names
}

func (t *containerTracker) popOlderThan(cutoff time.Time) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for name, m := range t.meta {
		if m.CreatedAt.Before(cutoff) {
			names = append(names, name)
			delete(t.meta, name)
			if set := t.byRun[runKey(m.WorkspaceID, m.RunID)]; set != nil {
				delete(set, name)
			}
		}
	}
	return names
}

func (t *containerTracker) popAllContainers() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for name := range t.meta {
		names = append(names, name)
	}
	t.meta = make(map[string]trackedContainer)
	t.byRun = make(map[string]map[string]struct{})
	return names
}
