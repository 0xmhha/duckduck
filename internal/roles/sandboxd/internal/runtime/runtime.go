// SPDX-License-Identifier: AGPL-3.0-only
// Package runtime implements DuckDuck's 3-tier sandbox isolation drivers (CP-25, ADR-004, OD-166, F-502):
//   1. GVisorDriver       ("isolated")           — Linux runsc (gVisor)
//   2. DockerDevRuncDriver("container_runc_dev") — opt-in hardened Docker (--sandbox-dev-runc)
//   3. NoIsolationDriver  ("no_isolation")       — fail-closed refusal of container / MCP execution (OD-65)
package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/exportgate"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/profile"
	"github.com/0xmhha/duckduck/sdk/mcp"
)

const (
	// DevRuncWarningBanner is the mandatory Korean warning banner for container_runc_dev mode (OD-166).
	DevRuncWarningBanner = "개발용 컨테이너 격리(runc) 모드입니다. 운영 환경은 Linux gVisor(runsc)가 필요합니다."
	// NoIsolationWarningBanner warns operators when no container isolation runtime is active (OD-150).
	NoIsolationWarningBanner = "격리 컨테이너 런타임이 없어 컨테이너 실행(MCP 등)이 차단됩니다. 운영 환경은 Linux gVisor(runsc), 로컬 개발은 --sandbox-dev-runc가 필요합니다."

	DefaultExecTimeout = 30 * time.Second
	MaxExecTimeout     = 120 * time.Second
	MaxOutputBytes     = 1 << 20 // 1 MiB cap on container stdout/stderr
)

// Sentinel errors for CP-25 isolation enforcement.
var (
	ErrIsolationUnavailable = errors.New("ERR_ISOLATION_UNAVAILABLE: container execution refused in no_isolation mode")
	ErrInvalidImage         = errors.New("ERR_SANDBOX_INVALID_IMAGE")
	ErrExecTimeout          = errors.New("ERR_SANDBOX_TIMEOUT")
)

// ContainerExecSpec defines a single hardened container execution.
type ContainerExecSpec struct {
	WorkspaceID string
	RunID       string
	Image       string
	Command     []string
	Stdin       []byte
	Timeout     time.Duration
}

// ContainerExecResult captures bounded stdout/stderr and exit status from a container run.
type ContainerExecResult struct {
	ExitCode      int
	Stdout        []byte
	Stderr        []byte
	IsolationUsed rpc.IsolationMode
}

// MCPExecOptions passes internal sandboxd orchestration options (surrogates, proxy, limits, signature key)
// without exposing arbitrary env overrides on the RPC wire.
type MCPExecOptions struct {
	SandboxID    string
	Profile      *profile.Spec
	Limits       *rpc.SandboxResourceLimits
	Env          map[string]string
	ProxyNetwork string
	ProxyURL     string
	VerifyPubKey ed25519.PublicKey
}

// SandboxRuntime is the 3-tier isolation driver contract (ADR-004, OD-166, F-502/F-504).
type SandboxRuntime interface {
	Mode() rpc.IsolationMode
	Status() rpc.SandboxStatusResp
	ExecContainer(ctx context.Context, spec ContainerExecSpec) (*ContainerExecResult, error)
	ExecProfile(ctx context.Context, spec ProfileExecSpec) (*ContainerExecResult, error)
	MCPExec(ctx context.Context, req rpc.MCPExecReq) (*rpc.MCPExecResp, error)
	MCPExecWithOptions(ctx context.Context, req rpc.MCPExecReq, opts MCPExecOptions) (*rpc.MCPExecResp, error)
	SelfCheck(ctx context.Context) SelfCheckResult
	CleanupRun(ctx context.Context, workspaceID, runID string) error
	CleanupWorkspace(ctx context.Context, workspaceID string) (int, error)
	KillByPluginOrDigest(ctx context.Context, pluginID, imageDigest string) int
	ReapOrphans(ctx context.Context, maxAge time.Duration) (int, error)
}

// ProcessIO abstracts a running container child process's stdio pipes.
type ProcessIO interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Wait() error
	Kill() error
}

// CommandRunner abstracts os/exec so startup self-checks and drivers are unit-testable without live Docker/runsc.
type CommandRunner interface {
	LookPath(file string) (string, error)
	CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error)
	StartStdio(ctx context.Context, name string, args ...string) (ProcessIO, error)
}

type osCommandRunner struct{}

func (osCommandRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (osCommandRunner) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (osCommandRunner) StartStdio(ctx context.Context, name string, args ...string) (ProcessIO, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &osProcessIO{cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

type osProcessIO struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
}

func (p *osProcessIO) Stdin() io.WriteCloser { return p.stdin }
func (p *osProcessIO) Stdout() io.ReadCloser { return p.stdout }
func (p *osProcessIO) Stderr() io.ReadCloser { return p.stderr }
func (p *osProcessIO) Wait() error           { return p.cmd.Wait() }
func (p *osProcessIO) Kill() error {
	_ = p.stdin.Close()
	if p.cmd.Process != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}

// DetectStatus performs F-502 startup self-check and returns the honest 3-tier isolation status.
func DetectStatus(devAllowRunc bool, dockerBin string) rpc.SandboxStatusResp {
	status, _ := detectStatusAndBin(devAllowRunc, dockerBin)
	return status
}

func detectStatusAndBin(devAllowRunc bool, dockerBin string) (rpc.SandboxStatusResp, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return DetectStatusAndBinWithRunner(ctx, devAllowRunc, dockerBin, goruntime.GOOS, osCommandRunner{})
}

// DetectStatusWithRunner executes the F-502 startup probe using an injectable runner and OS identifier.
func DetectStatusWithRunner(ctx context.Context, devAllowRunc bool, dockerBin, goos string, runner CommandRunner) rpc.SandboxStatusResp {
	status, _ := DetectStatusAndBinWithRunner(ctx, devAllowRunc, dockerBin, goos, runner)
	return status
}

// DetectStatusAndBinWithRunner executes the F-502 startup probe and also returns the resolved
// Docker CLI path (including Rancher Desktop ~/.rd/bin/docker and Homebrew auto-probe fallbacks)
// so SelectDriver passes the working binary path into the selected runtime driver.
func DetectStatusAndBinWithRunner(ctx context.Context, devAllowRunc bool, dockerBin, goos string, runner CommandRunner) (rpc.SandboxStatusResp, string) {
	now := time.Now().UTC()
	if runner == nil {
		runner = osCommandRunner{}
	}

	resolvedBin, err := resolveDockerBinary(dockerBin, runner)
	if err != nil || resolvedBin == "" {
		return rpc.SandboxStatusResp{
			Mode:           rpc.IsolationNone,
			RuntimeName:    "none",
			KernelIsolated: false,
			WarningBanner:  NoIsolationWarningBanner,
			CheckedAt:      now,
		}, ""
	}

	out, err := runner.CombinedOutput(ctx, resolvedBin, "info", "--format", "{{json .Runtimes}}")
	if err != nil {
		return rpc.SandboxStatusResp{
			Mode:           rpc.IsolationNone,
			RuntimeName:    "none",
			KernelIsolated: false,
			WarningBanner:  NoIsolationWarningBanner,
			CheckedAt:      now,
		}, ""
	}

	// Tier 1 (Production default): Linux with gVisor runsc registered in Docker runtimes.
	if goos == "linux" && hasRunscRuntime(out) {
		return rpc.SandboxStatusResp{
			Mode:           rpc.IsolationGVisor,
			RuntimeName:    "gvisor-runsc",
			KernelIsolated: true,
			WarningBanner:  "",
			CheckedAt:      now,
		}, resolvedBin
	}

	// Tier 2 (Local dev opt-in): --sandbox-dev-runc with reachable Docker daemon.
	if devAllowRunc {
		return rpc.SandboxStatusResp{
			Mode:           rpc.IsolationDockerDevRunc,
			RuntimeName:    "docker-runc-dev",
			KernelIsolated: false,
			ReasonCode:     "dev_opt_in_runc",
			WarningBanner:  DevRuncWarningBanner,
			CheckedAt:      now,
		}, resolvedBin
	}

	// Tier 3 (Fail-closed honest non-isolated state).
	return rpc.SandboxStatusResp{
		Mode:           rpc.IsolationNone,
		RuntimeName:    "none",
		KernelIsolated: false,
		ReasonCode:     "no_runtime",
		WarningBanner:  NoIsolationWarningBanner,
		CheckedAt:      now,
	}, resolvedBin
}

func resolveDockerBinary(dockerBin string, runner CommandRunner) (string, error) {
	explicit := strings.TrimSpace(dockerBin)
	if explicit != "" && explicit != "docker" {
		return runner.LookPath(explicit)
	}
	if p, err := runner.LookPath("docker"); err == nil && p != "" {
		return p, nil
	}
	candidates := make([]string, 0, 4)
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		candidates = append(candidates, filepath.Join(home, ".rd", "bin", "docker"))
	}
	candidates = append(candidates,
		"/opt/homebrew/bin/docker",
		"/usr/local/bin/docker",
		"/usr/bin/docker",
	)
	for _, cand := range candidates {
		if p, err := runner.LookPath(cand); err == nil && p != "" {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func hasRunscRuntime(dockerInfoJSON []byte) bool {
	trimmed := bytes.TrimSpace(dockerInfoJSON)
	if len(trimmed) == 0 {
		return false
	}
	var runtimes map[string]any
	if err := json.Unmarshal(trimmed, &runtimes); err == nil {
		_, ok := runtimes["runsc"]
		return ok
	}
	return strings.Contains(string(trimmed), `"runsc"`)
}

// SelectDriver detects isolation capabilities and constructs the matching SandboxRuntime driver,
// preserving the exact resolved Docker CLI path (e.g. ~/.rd/bin/docker).
func SelectDriver(devAllowRunc bool, dockerBin string) (SandboxRuntime, rpc.SandboxStatusResp) {
	status, resolvedBin := detectStatusAndBin(devAllowRunc, dockerBin)
	if resolvedBin == "" {
		resolvedBin = dockerBin
	}
	return NewDriverFromStatus(status, resolvedBin, nil), status
}

// NewDriverFromStatus instantiates the SandboxRuntime corresponding to a detected SandboxStatusResp.
func NewDriverFromStatus(status rpc.SandboxStatusResp, dockerBin string, runner CommandRunner) SandboxRuntime {
	switch status.Mode {
	case rpc.IsolationGVisor:
		return NewGVisorDriver(dockerBin, runner, status.CheckedAt)
	case rpc.IsolationDockerDevRunc:
		return NewDockerDevRuncDriver(dockerBin, runner, status.CheckedAt)
	default:
		return NewNoIsolationDriver(status.CheckedAt)
	}
}

// --- Shared Hardened Container Execution Engine ---

type containerTracker struct {
	mu      sync.Mutex
	byRun   map[string]map[string]struct{} // "ws/run" -> set of container names
	meta    map[string]trackedContainer    // containerName -> metadata
	workDir string
}

func newContainerTracker() *containerTracker {
	return &containerTracker{
		byRun:   make(map[string]map[string]struct{}),
		meta:    make(map[string]trackedContainer),
		workDir: filepath.Join(os.TempDir(), "duckduck-sandboxd"),
	}
}

func runKey(workspaceID, runID string) string {
	return sanitizeLabel(workspaceID) + "/" + sanitizeLabel(runID)
}

func (t *containerTracker) register(workspaceID, runID, containerName string) {
	k := runKey(workspaceID, runID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byRun[k] == nil {
		t.byRun[k] = make(map[string]struct{})
	}
	t.byRun[k][containerName] = struct{}{}
}

func (t *containerTracker) unregister(workspaceID, runID, containerName string) {
	k := runKey(workspaceID, runID)
	t.mu.Lock()
	defer t.mu.Unlock()
	if set := t.byRun[k]; set != nil {
		delete(set, containerName)
		if len(set) == 0 {
			delete(t.byRun, k)
		}
	}
}

func (t *containerTracker) popRunContainers(workspaceID, runID string) []string {
	k := runKey(workspaceID, runID)
	t.mu.Lock()
	defer t.mu.Unlock()
	set := t.byRun[k]
	delete(t.byRun, k)
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	return names
}

type dockerDriverBase struct {
	mode          rpc.IsolationMode
	runtimeName   string
	kernelIsol    bool
	warningBanner string
	dockerBin     string
	useRunsc      bool
	checkedAt     time.Time
	runner        CommandRunner
	tracker       *containerTracker
	quota         *workspaceQuota

	statusMu        sync.RWMutex
	selfCheckFailed bool
	selfCheckPassed bool
	lastReasonCode  string
	lastLatencyMs   int64
	microVMReady    bool
}

func (d *dockerDriverBase) Mode() rpc.IsolationMode {
	d.statusMu.RLock()
	failed := d.selfCheckFailed
	d.statusMu.RUnlock()
	if failed {
		return rpc.IsolationNone
	}
	return d.mode
}

func (d *dockerDriverBase) Status() rpc.SandboxStatusResp {
	d.statusMu.RLock()
	defer d.statusMu.RUnlock()
	if d.selfCheckFailed {
		return rpc.SandboxStatusResp{
			Mode:               rpc.IsolationNone,
			RuntimeName:        "none",
			KernelIsolated:     false,
			ReasonCode:         d.lastReasonCode,
			SelfCheckPassed:    false,
			SelfCheckLatencyMs: d.lastLatencyMs,
			WarningBanner:      NoIsolationWarningBanner,
			CheckedAt:          d.checkedAt,
		}
	}
	reason := d.lastReasonCode
	if reason == "" && d.mode == rpc.IsolationDockerDevRunc {
		reason = "dev_opt_in_runc"
	}
	return rpc.SandboxStatusResp{
		Mode:               d.mode,
		RuntimeName:        d.runtimeName,
		KernelIsolated:     d.kernelIsol,
		ReasonCode:         reason,
		SelfCheckPassed:    d.selfCheckPassed,
		SelfCheckLatencyMs: d.lastLatencyMs,
		MicroVMReady:       d.microVMReady,
		WarningBanner:      d.warningBanner,
		CheckedAt:          d.checkedAt,
	}
}

// BuildRunArgs constructs hardened docker run flags (ADR-004, F-503, F-540, F-612).
// Enforces @sha256: digest pinning, --memory-swap, --ulimit nofile, and --ipc=none.
func (d *dockerDriverBase) BuildRunArgs(containerName, workspaceID, runID, image string, command []string, interactive bool) ([]string, error) {
	if err := validateImage(image); err != nil {
		return nil, err
	}
	args := []string{"run", "--rm"}
	if interactive {
		args = append(args, "-i")
	}
	if d.useRunsc {
		args = append(args, "--runtime=runsc")
	}
	args = append(args,
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--ipc=none",
		"--pids-limit=128",
		"--memory=512m",
		"--memory-swap=512m",
		"--cpus=1",
		"--ulimit=nofile=512:512",
		"--user=65534:65534",
		"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m",
		"--name="+containerName,
		"--label=duckduck.sandbox="+sanitizeLabel(containerName),
		"--label=duckduck.workspace="+sanitizeLabel(workspaceID),
		"--label=duckduck.run="+sanitizeLabel(runID),
		image,
	)
	args = append(args, command...)
	return args, nil
}

func (d *dockerDriverBase) ExecContainer(ctx context.Context, spec ContainerExecSpec) (*ContainerExecResult, error) {
	timeout := normalizeTimeout(spec.Timeout)
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cName := makeContainerName(spec.WorkspaceID, spec.RunID)
	args, err := d.BuildRunArgs(cName, spec.WorkspaceID, spec.RunID, spec.Image, spec.Command, len(spec.Stdin) > 0)
	if err != nil {
		return nil, err
	}

	d.tracker.register(spec.WorkspaceID, spec.RunID, cName)
	defer d.tracker.unregister(spec.WorkspaceID, spec.RunID, cName)

	proc, err := d.runner.StartStdio(execCtx, d.dockerBin, args...)
	if err != nil {
		return nil, fmt.Errorf("start sandbox container: %w", err)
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

func (d *dockerDriverBase) MCPExec(ctx context.Context, req rpc.MCPExecReq) (*rpc.MCPExecResp, error) {
	return d.MCPExecWithOptions(ctx, req, MCPExecOptions{})
}

func (d *dockerDriverBase) MCPExecWithOptions(ctx context.Context, req rpc.MCPExecReq, opts MCPExecOptions) (*rpc.MCPExecResp, error) {
	if d.Mode() == rpc.IsolationNone {
		return nil, ErrIsolationUnavailable
	}
	if strings.TrimSpace(req.ToolName) == "" {
		return nil, errors.New("sandboxd: mcp tool_name is required")
	}
	if !d.quota.acquire(req.WorkspaceID) {
		return nil, ErrQuotaExceeded
	}
	defer d.quota.release(req.WorkspaceID)

	timeout := DefaultExecTimeout
	if req.TimeoutSec > 0 {
		timeout = normalizeTimeout(time.Duration(req.TimeoutSec) * time.Second)
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Build hardened F-540/F-612 plugin_run args (enforcing @sha256: digest, host arch, clamped limits, none vs proxy_only).
	var prof profile.Spec
	if opts.Profile != nil {
		prof = *opts.Profile
	} else {
		reg, _ := profile.NewDefaultRegistry(nil)
		prof, _ = reg.Get(profile.NamePluginRun)
	}
	if len(req.AllowedDomains) == 0 {
		prof.NetworkMode = profile.NetNone
	}
	var effLimits rpc.SandboxResourceLimits
	if opts.Limits != nil {
		effLimits = *opts.Limits
	} else {
		effLimits, _ = profile.TightenLimits(prof.Limits, req.ResourceLimits)
	}

	cName := makeContainerName(req.WorkspaceID, req.RunID)
	sandboxID := opts.SandboxID
	if sandboxID == "" {
		sandboxID = cName
	}
	args, err := d.BuildProfileRunArgs(cName, ProfileExecSpec{
		SandboxID:      sandboxID,
		WorkspaceID:    req.WorkspaceID,
		RunID:          req.RunID,
		StepID:         req.StepID,
		PluginID:       req.PluginID,
		ImageSignature: req.ImageSignature,
		TargetArch:     req.TargetArch,
		VerifyPubKey:   opts.VerifyPubKey,
		Profile:        prof,
		Limits:         effLimits,
		Image:          req.Image,
		Command:        req.Command,
		Env:            opts.Env,
		ProxyNetwork:   opts.ProxyNetwork,
		ProxyURL:       opts.ProxyURL,
	}, true)
	if err != nil {
		return nil, err
	}

	d.tracker.registerMeta(trackedContainer{
		Name:        cName,
		SandboxID:   sandboxID,
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		PluginID:    req.PluginID,
		ImageDigest: profile.ExtractDigest(req.Image),
		ProfileName: profile.NamePluginRun,
		CreatedAt:   time.Now().UTC(),
	})
	defer d.tracker.unregisterMeta(req.WorkspaceID, req.RunID, cName)

	proc, err := d.runner.StartStdio(execCtx, d.dockerBin, args...)
	if err != nil {
		return nil, fmt.Errorf("start mcp sandbox container: %w", err)
	}

	// Drain stderr asynchronously so container never blocks on stderr pipe.
	var stderrBuf bytes.Buffer
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(&stderrBuf, io.LimitReader(proc.Stderr(), 64<<10))
	}()

	type callOutcome struct {
		resp *mcp.CallToolResponse
		err  error
	}
	outcomeCh := make(chan callOutcome, 1)
	go func() {
		client := mcp.NewClient(proc.Stdout(), proc.Stdin())
		resp, callErr := client.CallTool(execCtx, mcp.CallToolRequest{
			Name:      req.ToolName,
			Arguments: req.Arguments,
		})
		outcomeCh <- callOutcome{resp: resp, err: callErr}
	}()

	var outcome callOutcome
	select {
	case outcome = <-outcomeCh:
	case <-execCtx.Done():
		_ = proc.Kill()
		d.forceRemoveContainer(cName)
		<-outcomeCh
		_ = proc.Wait()
		<-stderrDone
		return nil, ErrExecTimeout
	}

	// Close stdin to signal clean shutdown to the disposable MCP container;
	// wait briefly for graceful exit before escalating to Kill + forceRemove.
	_ = proc.Stdin().Close()
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_ = proc.Wait()
	}()
	select {
	case <-waitDone:
	case <-time.After(200 * time.Millisecond):
		_ = proc.Kill()
		d.forceRemoveContainer(cName)
		<-waitDone
	}
	<-stderrDone

	if outcome.err != nil {
		return nil, fmt.Errorf("mcp tools/call %q failed: %w", req.ToolName, outcome.err)
	}

	return &rpc.MCPExecResp{
		Output:        flattenMCPContent(outcome.resp),
		IsError:       outcome.resp != nil && outcome.resp.IsError,
		StderrSummary: exportgate.RedactStderr(stderrBuf.Bytes(), exportgate.DefaultMaxStderrBytes),
		SandboxID:     sandboxID,
		IsolationUsed: d.mode,
	}, nil
}

func (d *dockerDriverBase) CleanupRun(ctx context.Context, workspaceID, runID string) error {
	names := d.tracker.popRunContainers(workspaceID, runID)
	for _, cName := range names {
		d.forceRemoveContainer(cName)
	}
	// Remove any per-run temporary host workspace directory if present.
	if workspaceID != "" && runID != "" {
		runDir := filepath.Join(d.tracker.workDir, sanitizeLabel(workspaceID), sanitizeLabel(runID))
		if err := os.RemoveAll(runDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (d *dockerDriverBase) forceRemoveContainer(containerName string) {
	rmCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = d.runner.CombinedOutput(rmCtx, d.dockerBin, "rm", "-f", containerName)
}

// --- Driver 1: GVisorDriver (isolated) ---

// GVisorDriver runs containers under Linux gVisor (runsc) with full hardening flags (ADR-004).
type GVisorDriver struct {
	dockerDriverBase
}

// NewGVisorDriver constructs the production Linux runsc driver.
func NewGVisorDriver(dockerBin string, runner CommandRunner, checkedAt time.Time) *GVisorDriver {
	if strings.TrimSpace(dockerBin) == "" {
		dockerBin = "docker"
	}
	if runner == nil {
		runner = osCommandRunner{}
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return &GVisorDriver{
		dockerDriverBase: dockerDriverBase{
			mode:          rpc.IsolationGVisor,
			runtimeName:   "gvisor-runsc",
			kernelIsol:    true,
			warningBanner: "",
			dockerBin:     dockerBin,
			useRunsc:      true,
			checkedAt:     checkedAt,
			runner:        runner,
			tracker:       newContainerTracker(),
			quota:         newWorkspaceQuota(profile.DefaultWorkspaceConcCap),
		},
	}
}

// --- Driver 2: DockerDevRuncDriver (container_runc_dev) ---

// DockerDevRuncDriver runs hardened local dev Docker containers (opt-in --sandbox-dev-runc).
type DockerDevRuncDriver struct {
	dockerDriverBase
}

// NewDockerDevRuncDriver constructs the opt-in local development hardened Docker driver.
func NewDockerDevRuncDriver(dockerBin string, runner CommandRunner, checkedAt time.Time) *DockerDevRuncDriver {
	if strings.TrimSpace(dockerBin) == "" {
		dockerBin = "docker"
	}
	if runner == nil {
		runner = osCommandRunner{}
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return &DockerDevRuncDriver{
		dockerDriverBase: dockerDriverBase{
			mode:          rpc.IsolationDockerDevRunc,
			runtimeName:   "docker-runc-dev",
			kernelIsol:    false,
			warningBanner: DevRuncWarningBanner,
			dockerBin:     dockerBin,
			useRunsc:      false,
			checkedAt:     checkedAt,
			runner:        runner,
			tracker:       newContainerTracker(),
			quota:         newWorkspaceQuota(profile.DefaultWorkspaceConcCap),
		},
	}
}

// --- Driver 3: NoIsolationDriver (no_isolation, fail-closed OD-65) ---

// NoIsolationDriver honestly reports no_isolation and refuses all container/MCP execution fail-closed.
type NoIsolationDriver struct {
	checkedAt time.Time
	workDir   string
}

// NewNoIsolationDriver constructs the fail-closed non-isolated driver.
func NewNoIsolationDriver(checkedAt time.Time) *NoIsolationDriver {
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return &NoIsolationDriver{
		checkedAt: checkedAt,
		workDir:   filepath.Join(os.TempDir(), "duckduck-sandboxd"),
	}
}

func (d *NoIsolationDriver) Mode() rpc.IsolationMode { return rpc.IsolationNone }

func (d *NoIsolationDriver) Status() rpc.SandboxStatusResp {
	return rpc.SandboxStatusResp{
		Mode:           rpc.IsolationNone,
		RuntimeName:    "none",
		KernelIsolated: false,
		ReasonCode:     "no_runtime",
		WarningBanner:  NoIsolationWarningBanner,
		CheckedAt:      d.checkedAt,
	}
}

func (d *NoIsolationDriver) ExecContainer(ctx context.Context, spec ContainerExecSpec) (*ContainerExecResult, error) {
	return nil, ErrIsolationUnavailable
}

func (d *NoIsolationDriver) ExecProfile(ctx context.Context, spec ProfileExecSpec) (*ContainerExecResult, error) {
	return nil, ErrIsolationUnavailable
}

func (d *NoIsolationDriver) MCPExec(ctx context.Context, req rpc.MCPExecReq) (*rpc.MCPExecResp, error) {
	return nil, ErrIsolationUnavailable
}

func (d *NoIsolationDriver) MCPExecWithOptions(ctx context.Context, req rpc.MCPExecReq, _ MCPExecOptions) (*rpc.MCPExecResp, error) {
	return nil, ErrIsolationUnavailable
}

func (d *NoIsolationDriver) SelfCheck(ctx context.Context) SelfCheckResult {
	return SelfCheckResult{
		Passed:     false,
		Mode:       rpc.IsolationNone,
		ReasonCode: "no_runtime",
		CheckedAt:  time.Now().UTC(),
		Err:        ErrIsolationUnavailable,
	}
}

func (d *NoIsolationDriver) CleanupRun(ctx context.Context, workspaceID, runID string) error {
	if workspaceID != "" && runID != "" {
		runDir := filepath.Join(d.workDir, sanitizeLabel(workspaceID), sanitizeLabel(runID))
		if err := os.RemoveAll(runDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (d *NoIsolationDriver) CleanupWorkspace(ctx context.Context, workspaceID string) (int, error) {
	if strings.TrimSpace(workspaceID) == "" {
		return 0, nil
	}
	wsDir := filepath.Join(d.workDir, sanitizeLabel(workspaceID))
	if err := os.RemoveAll(wsDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	return 0, nil
}

func (d *NoIsolationDriver) KillByPluginOrDigest(ctx context.Context, pluginID, imageDigest string) int {
	return 0
}

func (d *NoIsolationDriver) ReapOrphans(ctx context.Context, maxAge time.Duration) (int, error) {
	return 0, nil
}

// --- Helpers ---

func validateImage(image string) error {
	if err := profile.ValidateImageDigest(image, "", nil); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidImage, err)
	}
	return nil
}

func sanitizeLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func makeContainerName(workspaceID, runID string) string {
	ws := sanitizeLabel(workspaceID)
	rn := sanitizeLabel(runID)
	if len(ws) > 12 {
		ws = ws[:12]
	}
	if len(rn) > 12 {
		rn = rn[:12]
	}
	return fmt.Sprintf("dd-sbx-%s-%s-%d", ws, rn, time.Now().UnixNano())
}

func normalizeTimeout(t time.Duration) time.Duration {
	if t <= 0 {
		return DefaultExecTimeout
	}
	if t > MaxExecTimeout {
		return MaxExecTimeout
	}
	return t
}

func flattenMCPContent(resp *mcp.CallToolResponse) string {
	if resp == nil || len(resp.Content) == 0 {
		return ""
	}
	parts := make([]string, 0, len(resp.Content))
	for _, item := range resp.Content {
		if item.Text != "" {
			parts = append(parts, item.Text)
		} else if item.Data != "" {
			parts = append(parts, item.Data)
		}
	}
	return strings.Join(parts, "\n")
}
