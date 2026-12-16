// SPDX-License-Identifier: AGPL-3.0-only
// Package pluginstorage implements F-615 D-71 isolated encrypted per-(workspace_id, plugin_id)
// KV storage with quota enforcement, GP-8/SR-54 secret-literal rejection, mandatory
// WrittenByAgent / Grade (>= D-C2) / Provenance (external) metadata, fail-closed corrupt-item
// withholding with audit callback (TC-615-7), and F-652 3-scope purge (plugin/agent/workspace).
package pluginstorage

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
	"github.com/jackc/pgx/v5"
)

const (
	// TableName is the canonical PostgreSQL table and keys DEK owner ACL name (E-98 / OD-169).
	TableName = "app.plugin_storage"

	// DefaultQuotaMB is the default per-(workspace_id, plugin_id) storage quota (F-615).
	DefaultQuotaMB = 10
	// MaxQuotaMB is the hard upper bound per-(workspace_id, plugin_id) storage quota (F-604/F-615).
	MaxQuotaMB = 1024

	storageFileName = "plugin_storage.enc"
	localKeyName    = "plugin_storage.key"
)

var (
	// ErrInvalidRequest indicates missing or malformed plugin storage request parameters.
	ErrInvalidRequest = errors.New("pluginstorage: invalid request")
	// ErrQuotaExceeded indicates a write would exceed the per-(workspace_id, plugin_id) quota (F-615).
	ErrQuotaExceeded = errors.New("pluginstorage: per-plugin storage quota exceeded (F-615)")
	// ErrSecretStorageForbidden rejects writes containing secret-format literals (F-615 MUST NOT 5, SR-54).
	ErrSecretStorageForbidden = errors.New("pluginstorage: storing secret literals in plugin storage is forbidden (F-615/GP-8/SR-54)")
	// ErrCorruptItem indicates missing, invalid, or tampered metadata or ciphertext (TC-615-7).
	ErrCorruptItem = errors.New("pluginstorage: item metadata invalid or corrupted; withheld (F-615)")
)

// GuardChecker evaluates GP-8 guard rules on plugin storage writes when wired.
type GuardChecker func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error)

// WithheldCallback is invoked whenever Get or List withholds a corrupt/unlabeled item (TC-615-7).
type WithheldCallback func(ctx context.Context, wsID, pluginID, agentID, key string)

// Config configures a D-71 isolated plugin storage Store.
type Config struct {
	KeysClient     *keysengine.Client
	DB             *dal.DB
	DataDir        string
	LocalKey       []byte // Optional 32-byte fallback key when KeysClient is nil (unit tests)
	GuardCheck     GuardChecker
	OnItemWithheld WithheldCallback
	Now            func() time.Time
}

type partitionKey struct {
	WorkspaceID string
	PluginID    string
}

type storedPayload struct {
	Key            string              `json:"key"`
	Value          string              `json:"value"`
	WrittenByAgent string              `json:"written_by_agent"`
	Grade          manifest.DataClass  `json:"grade"`
	Provenance     manifest.Provenance `json:"provenance"`
	SizeBytes      int                 `json:"size_bytes"`
	UpdatedAt      time.Time           `json:"updated_at"`
}

type storedRecord struct {
	ID             string              `json:"id"`
	WorkspaceID    string              `json:"workspace_id"`
	PluginID       string              `json:"plugin_id"`
	Key            string              `json:"key"`
	WrittenByAgent string              `json:"written_by_agent"`
	Grade          manifest.DataClass  `json:"grade"`
	Provenance     manifest.Provenance `json:"provenance"`
	SizeBytes      int                 `json:"size_bytes"`
	UpdatedAt      time.Time           `json:"updated_at"`
	KeyVersion     int                 `json:"key_version"`
	WrappedDEK     []byte              `json:"wrapped_dek"`
	Ciphertext     []byte              `json:"ciphertext"`
}

type persistedSnapshot struct {
	Version int            `json:"version"`
	Records []storedRecord `json:"records"`
}

// Store implements encrypted, strictly partitioned D-71 plugin KV storage.
type Store struct {
	keys           *keysengine.Client
	db             *dal.DB
	dataDir        string
	localKey       []byte
	guardCheck     GuardChecker
	onItemWithheld WithheldCallback
	nowFn          func() time.Time

	mu    sync.RWMutex
	items map[partitionKey]map[string]*storedRecord
}

var (
	reSecretPEM    = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	reSecretAWS    = regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`)
	reSecretGH     = regexp.MustCompile(`(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{22,})`)
	reSecretSK     = regexp.MustCompile(`(?:sk-ant-[A-Za-z0-9_\-]{12,}|sk-(?:proj-|svcacct-|admin-|live-|test-)?[A-Za-z0-9_\-]{12,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})`)
	reSecretJWT    = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}`)
	reSecretDBURI  = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^/\s@]{4,}@[^\s]+`)
	reSecretBearer = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9_\-\.=+/]{16,}`)
)

// New constructs a Store and loads any persisted encrypted records from DataDir.
func New(cfg Config) (*Store, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var localKey []byte
	if len(cfg.LocalKey) == envelope.DEKSize {
		localKey = append([]byte(nil), cfg.LocalKey...)
	} else if cfg.KeysClient == nil {
		var err error
		localKey, err = loadOrCreateLocalKey(cfg.DataDir)
		if err != nil {
			return nil, fmt.Errorf("pluginstorage: init local key: %w", err)
		}
	}

	s := &Store{
		keys:           cfg.KeysClient,
		db:             cfg.DB,
		dataDir:        cfg.DataDir,
		localKey:       localKey,
		guardCheck:     cfg.GuardCheck,
		onItemWithheld: cfg.OnItemWithheld,
		nowFn:          nowFn,
		items:          make(map[partitionKey]map[string]*storedRecord),
	}

	if err := s.loadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

// Op dispatches a get, put, delete, or list operation on the isolated plugin store.
func (s *Store) Op(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	switch strings.ToLower(strings.TrimSpace(req.Op)) {
	case "put":
		return s.Put(ctx, req)
	case "get":
		return s.Get(ctx, req)
	case "delete":
		return s.Delete(ctx, req)
	case "list":
		return s.List(ctx, req)
	default:
		return &rpc.PluginStorageOpResp{OK: false, Error: "unsupported op"}, fmt.Errorf("%w: unsupported op %q", ErrInvalidRequest, req.Op)
	}
}

// Put encrypts and stores a value under (workspace_id, plugin_id, key), enforcing:
//   - GP-8 / SR-54 secret-literal rejection
//   - Per-(workspace_id, plugin_id) quota (default 10 MiB, max 1024 MiB)
//   - Mandatory WrittenByAgent, Grade >= D-C2, and Provenance = external
func (s *Store) Put(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	pluginID := strings.TrimSpace(req.PluginID)
	agentID := strings.TrimSpace(req.AgentID)
	key := strings.TrimSpace(req.Key)
	if wsID == "" || pluginID == "" || agentID == "" || key == "" {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrInvalidRequest.Error()}, fmt.Errorf("%w: workspace_id, plugin_id, agent_id, and key are required", ErrInvalidRequest)
	}

	// F-615 MUST NOT 5 / SR-54: Reject secret-format literals without ever logging the value.
	if containsSecretLiteral(key) || containsSecretLiteral(req.Value) {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrSecretStorageForbidden.Error()}, ErrSecretStorageForbidden
	}
	if s.guardCheck != nil {
		gResp, err := s.guardCheck(ctx, rpc.GuardCheckReq{
			GP:            rpc.GP8,
			WorkspaceID:   wsID,
			AgentID:       agentID,
			Provenance:    manifest.ProvenanceExternal,
			DataClass:     effectiveGrade(req.RunGrade),
			StorageTarget: "plugin_storage",
			Content:       key + "\n" + req.Value,
		})
		if err != nil {
			return &rpc.PluginStorageOpResp{OK: false, Error: "guard GP-8 check unavailable"}, fmt.Errorf("pluginstorage: guard GP-8 check failed: %w", err)
		}
		if gResp != nil && (gResp.Verdict == rpc.VerdictBlock || hasSecretFinding(gResp.Findings)) {
			return &rpc.PluginStorageOpResp{OK: false, Error: ErrSecretStorageForbidden.Error()}, ErrSecretStorageForbidden
		}
	}

	quotaBytes := resolveQuotaBytes(req.QuotaMB)
	itemSize := len(key) + len(req.Value)
	grade := effectiveGrade(req.RunGrade)
	prov := manifest.ProvenanceExternal
	now := s.nowFn().UTC()
	pk := partitionKey{WorkspaceID: wsID, PluginID: pluginID}

	// Check quota and determine record ID under read lock first (re-checked atomically on write).
	s.mu.RLock()
	part := s.items[pk]
	var usedBytes int64
	var existingID string
	for k, rec := range part {
		if k == key {
			existingID = rec.ID
			continue
		}
		usedBytes += int64(rec.SizeBytes)
	}
	s.mu.RUnlock()

	if usedBytes+int64(itemSize) > quotaBytes {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrQuotaExceeded.Error()}, ErrQuotaExceeded
	}

	recordID := existingID
	if recordID == "" {
		recordID = newUUID()
	}

	payload := storedPayload{
		Key:            key,
		Value:          req.Value,
		WrittenByAgent: agentID,
		Grade:          grade,
		Provenance:     prov,
		SizeBytes:      itemSize,
		UpdatedAt:      now,
	}
	wrappedDEK, keyVer, ciphertext, err := s.encryptRecord(ctx, wsID, recordID, payload)
	if err != nil {
		return &rpc.PluginStorageOpResp{OK: false, Error: "encryption failed"}, fmt.Errorf("pluginstorage: encrypt record: %w", err)
	}

	rec := &storedRecord{
		ID:             recordID,
		WorkspaceID:    wsID,
		PluginID:       pluginID,
		Key:            key,
		WrittenByAgent: agentID,
		Grade:          grade,
		Provenance:     prov,
		SizeBytes:      itemSize,
		UpdatedAt:      now,
		KeyVersion:     keyVer,
		WrappedDEK:     wrappedDEK,
		Ciphertext:     ciphertext,
	}

	s.mu.Lock()
	part = s.items[pk]
	usedBytes = 0
	for k, existing := range part {
		if k == key {
			continue
		}
		usedBytes += int64(existing.SizeBytes)
	}
	if usedBytes+int64(itemSize) > quotaBytes {
		s.mu.Unlock()
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrQuotaExceeded.Error()}, ErrQuotaExceeded
	}
	if part == nil {
		part = make(map[string]*storedRecord)
		s.items[pk] = part
	}
	prev := part[key]
	part[key] = rec
	diskErr := s.persistToDiskLocked()
	if diskErr != nil {
		if prev != nil {
			part[key] = prev
		} else {
			delete(part, key)
		}
		s.mu.Unlock()
		return &rpc.PluginStorageOpResp{OK: false, Error: "persist failed"}, diskErr
	}
	s.mu.Unlock()

	if err := s.upsertPG(ctx, rec); err != nil {
		return &rpc.PluginStorageOpResp{OK: false, Error: "pg persist failed"}, err
	}

	return &rpc.PluginStorageOpResp{
		OK:    true,
		Found: true,
		Item: &rpc.PluginStorageItemDTO{
			Key:            rec.Key,
			WrittenByAgent: rec.WrittenByAgent,
			Grade:          rec.Grade,
			Provenance:     rec.Provenance,
			SizeBytes:      rec.SizeBytes,
			UpdatedAt:      rec.UpdatedAt,
		},
	}, nil
}

// Get decrypts and returns a single item strictly within (workspace_id, plugin_id).
// If metadata is missing, invalid, or corrupted, the item is withheld fail-closed
// with Withheld=true (zero value returned) and OnItemWithheld is invoked (TC-615-7).
func (s *Store) Get(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	pluginID := strings.TrimSpace(req.PluginID)
	key := strings.TrimSpace(req.Key)
	if wsID == "" || pluginID == "" || key == "" {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrInvalidRequest.Error()}, fmt.Errorf("%w: workspace_id, plugin_id, and key are required", ErrInvalidRequest)
	}

	pk := partitionKey{WorkspaceID: wsID, PluginID: pluginID}
	s.mu.RLock()
	var recCopy *storedRecord
	if part := s.items[pk]; part != nil {
		if rec := part[key]; rec != nil {
			cp := cloneRecord(rec)
			recCopy = &cp
		}
	}
	s.mu.RUnlock()

	if recCopy == nil {
		return &rpc.PluginStorageOpResp{OK: true, Found: false}, nil
	}

	dto, ok := s.decryptAndValidate(ctx, recCopy)
	if !ok {
		s.notifyWithheld(ctx, wsID, pluginID, firstNonEmpty(strings.TrimSpace(req.AgentID), recCopy.WrittenByAgent), key)
		return &rpc.PluginStorageOpResp{
			OK:       false,
			Found:    true,
			Withheld: true,
			Error:    ErrCorruptItem.Error(),
		}, nil
	}
	return &rpc.PluginStorageOpResp{
		OK:    true,
		Found: true,
		Item:  dto,
	}, nil
}

// List decrypts and returns all valid items strictly within (workspace_id, plugin_id).
// Any item with missing, invalid, or corrupted metadata is withheld (excluded from Items,
// Withheld=true set on response, and OnItemWithheld invoked for each withheld key).
func (s *Store) List(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	pluginID := strings.TrimSpace(req.PluginID)
	if wsID == "" || pluginID == "" {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrInvalidRequest.Error()}, fmt.Errorf("%w: workspace_id and plugin_id are required", ErrInvalidRequest)
	}

	pk := partitionKey{WorkspaceID: wsID, PluginID: pluginID}
	s.mu.RLock()
	part := s.items[pk]
	records := make([]storedRecord, 0, len(part))
	for _, rec := range part {
		records = append(records, cloneRecord(rec))
	}
	s.mu.RUnlock()

	slices.SortFunc(records, func(a, b storedRecord) int {
		return strings.Compare(a.Key, b.Key)
	})

	items := make([]rpc.PluginStorageItemDTO, 0, len(records))
	anyWithheld := false
	reqAgent := strings.TrimSpace(req.AgentID)
	for i := range records {
		rec := &records[i]
		dto, ok := s.decryptAndValidate(ctx, rec)
		if !ok {
			anyWithheld = true
			s.notifyWithheld(ctx, wsID, pluginID, firstNonEmpty(reqAgent, rec.WrittenByAgent), rec.Key)
			continue
		}
		items = append(items, *dto)
	}

	return &rpc.PluginStorageOpResp{
		OK:       true,
		Found:    len(items) > 0,
		Items:    items,
		Withheld: anyWithheld,
	}, nil
}

// Delete removes a single key strictly within (workspace_id, plugin_id).
func (s *Store) Delete(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	pluginID := strings.TrimSpace(req.PluginID)
	key := strings.TrimSpace(req.Key)
	if wsID == "" || pluginID == "" || key == "" {
		return &rpc.PluginStorageOpResp{OK: false, Error: ErrInvalidRequest.Error()}, fmt.Errorf("%w: workspace_id, plugin_id, and key are required", ErrInvalidRequest)
	}

	pk := partitionKey{WorkspaceID: wsID, PluginID: pluginID}
	s.mu.Lock()
	var deletedID string
	if part := s.items[pk]; part != nil {
		if rec, ok := part[key]; ok {
			deletedID = rec.ID
			delete(part, key)
			if len(part) == 0 {
				delete(s.items, pk)
			}
			if err := s.persistToDiskLocked(); err != nil {
				s.mu.Unlock()
				return &rpc.PluginStorageOpResp{OK: false, Error: "persist failed"}, err
			}
		}
	}
	s.mu.Unlock()

	if deletedID != "" {
		_ = s.deletePG(ctx, wsID, deletedID)
	}
	return &rpc.PluginStorageOpResp{OK: true, Found: deletedID != ""}, nil
}

// Purge implements F-652 3-scope plugin storage purge (OD-59, OD-162, AC-652-6/8, TC-652-7):
//   - Scope == "plugin": delete all items for (wsID, pluginID)
//   - Scope == "agent": delete ONLY items in wsID where WrittenByAgent == agentID (optionally filtered by pluginID)
//   - Scope == "workspace": delete all items in wsID
func (s *Store) Purge(ctx context.Context, req rpc.PluginStoragePurgeReq) (*rpc.PluginStoragePurgeResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	pluginID := strings.TrimSpace(req.PluginID)
	agentID := strings.TrimSpace(req.AgentID)

	if wsID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest)
	}

	switch scope {
	case "plugin":
		if pluginID == "" {
			return nil, fmt.Errorf("%w: plugin_id is required for plugin purge scope", ErrInvalidRequest)
		}
	case "agent":
		if agentID == "" {
			return nil, fmt.Errorf("%w: agent_id is required for agent purge scope", ErrInvalidRequest)
		}
	case "workspace":
	default:
		return nil, fmt.Errorf("%w: unsupported purge scope %q", ErrInvalidRequest, req.Scope)
	}

	purged := 0
	s.mu.Lock()
	switch scope {
	case "plugin":
		pk := partitionKey{WorkspaceID: wsID, PluginID: pluginID}
		if part := s.items[pk]; part != nil {
			purged = len(part)
			delete(s.items, pk)
		}
	case "agent":
		for pk, part := range s.items {
			if pk.WorkspaceID != wsID {
				continue
			}
			if pluginID != "" && pk.PluginID != pluginID {
				continue
			}
			for k, rec := range part {
				if rec.WrittenByAgent == agentID {
					delete(part, k)
					purged++
				}
			}
			if len(part) == 0 {
				delete(s.items, pk)
			}
		}
	case "workspace":
		for pk, part := range s.items {
			if pk.WorkspaceID != wsID {
				continue
			}
			purged += len(part)
			delete(s.items, pk)
		}
	}
	if purged > 0 {
		if err := s.persistToDiskLocked(); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	s.mu.Unlock()

	_ = s.purgePG(ctx, scope, wsID, pluginID, agentID)
	return &rpc.PluginStoragePurgeResp{PurgedCount: purged}, nil
}

// CorruptMetadataForTest mutates stored metadata on an entry in-place so unit tests can
// verify TC-615-7 fail-closed read withholding and plugin_storage_item_withheld auditing.
func (s *Store) CorruptMetadataForTest(wsID, pluginID, key string, grade manifest.DataClass, prov manifest.Provenance) bool {
	pk := partitionKey{WorkspaceID: strings.TrimSpace(wsID), PluginID: strings.TrimSpace(pluginID)}
	s.mu.Lock()
	defer s.mu.Unlock()
	part := s.items[pk]
	if part == nil {
		return false
	}
	rec, ok := part[strings.TrimSpace(key)]
	if !ok || rec == nil {
		return false
	}
	rec.Grade = grade
	rec.Provenance = prov
	_ = s.persistToDiskLocked()
	return true
}

func (s *Store) decryptAndValidate(ctx context.Context, rec *storedRecord) (*rpc.PluginStorageItemDTO, bool) {
	if rec == nil || rec.ID == "" || rec.WorkspaceID == "" || rec.PluginID == "" || rec.Key == "" {
		return nil, false
	}
	// Outer metadata checks (F-615 MUST 10, TC-615-7): Grade must be >= D-C2 and Provenance locked to external.
	if !isValidStoredGrade(rec.Grade) || rec.Provenance != manifest.ProvenanceExternal || strings.TrimSpace(rec.WrittenByAgent) == "" {
		return nil, false
	}

	var payload storedPayload
	if err := s.decryptRecord(ctx, rec.WorkspaceID, rec.ID, rec.WrappedDEK, rec.KeyVersion, rec.Ciphertext, &payload); err != nil {
		return nil, false
	}

	// Inner encrypted metadata cross-check: reject any tampering or mismatch.
	if !isValidStoredGrade(payload.Grade) || payload.Grade != rec.Grade {
		return nil, false
	}
	if payload.Provenance != manifest.ProvenanceExternal || payload.Provenance != rec.Provenance {
		return nil, false
	}
	if payload.Key != rec.Key || strings.TrimSpace(payload.WrittenByAgent) == "" || payload.WrittenByAgent != rec.WrittenByAgent {
		return nil, false
	}

	return &rpc.PluginStorageItemDTO{
		Key:            payload.Key,
		Value:          payload.Value,
		WrittenByAgent: payload.WrittenByAgent,
		Grade:          payload.Grade,
		Provenance:     payload.Provenance,
		SizeBytes:      payload.SizeBytes,
		UpdatedAt:      payload.UpdatedAt,
	}, true
}

func (s *Store) notifyWithheld(ctx context.Context, wsID, pluginID, agentID, key string) {
	if s.onItemWithheld != nil {
		s.onItemWithheld(ctx, wsID, pluginID, agentID, key)
	}
}

func (s *Store) encryptRecord(ctx context.Context, wsID, recordID string, payload storedPayload) (wrappedDEK []byte, keyVer int, ciphertext []byte, err error) {
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, 0, nil, err
	}
	defer envelope.Zeroize(dek)

	ciphertext, err = envelope.EncryptBody(TableName, "workspace", wsID, recordID, dek, payload)
	if err != nil {
		return nil, 0, nil, err
	}

	if s.keys != nil {
		resp, wrapErr := s.keys.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeWorkspace,
			ScopeID:      wsID,
			Table:        TableName,
			RecordID:     recordID,
			PlaintextDEK: dek,
		})
		if wrapErr != nil || resp == nil || len(resp.WrappedDEK) == 0 {
			return nil, 0, nil, fmt.Errorf("wrap DEK via keys: %w", wrapErr)
		}
		return resp.WrappedDEK, resp.KeyVersion, ciphertext, nil
	}

	if len(s.localKey) != envelope.DEKSize {
		return nil, 0, nil, errors.New("no encryption key available")
	}
	wrapped, err := envelope.EncryptBody(TableName+".dek", "workspace", wsID, recordID, s.localKey, dek)
	if err != nil {
		return nil, 0, nil, err
	}
	return wrapped, 1, ciphertext, nil
}

func (s *Store) decryptRecord(ctx context.Context, wsID, recordID string, wrappedDEK []byte, keyVer int, ciphertext []byte, out *storedPayload) error {
	var dek []byte
	if s.keys != nil {
		resp, err := s.keys.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      TableName,
			RecordID:   recordID,
			WrappedDEK: wrappedDEK,
			KeyVersion: keyVer,
		})
		if err != nil || resp == nil || len(resp.PlaintextDEK) != envelope.DEKSize {
			return fmt.Errorf("unwrap DEK via keys: %w", err)
		}
		dek = resp.PlaintextDEK
	} else {
		if len(s.localKey) != envelope.DEKSize {
			return errors.New("no decryption key available")
		}
		if err := envelope.DecryptBody(TableName+".dek", "workspace", wsID, recordID, s.localKey, wrappedDEK, &dek); err != nil {
			return err
		}
	}
	defer envelope.Zeroize(dek)

	return envelope.DecryptBody(TableName, "workspace", wsID, recordID, dek, ciphertext, out)
}

func (s *Store) storagePath() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, storageFileName)
}

func (s *Store) persistToDiskLocked() error {
	path := s.storagePath()
	if path == "" {
		return nil
	}
	snap := persistedSnapshot{Version: 1}
	for _, part := range s.items {
		for _, rec := range part {
			snap.Records = append(snap.Records, cloneRecord(rec))
		}
	}
	slices.SortFunc(snap.Records, func(a, b storedRecord) int {
		if c := strings.Compare(a.WorkspaceID, b.WorkspaceID); c != 0 {
			return c
		}
		if c := strings.Compare(a.PluginID, b.PluginID); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	raw, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("pluginstorage: marshal snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("pluginstorage: mkdir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("pluginstorage: write snapshot: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("pluginstorage: rename snapshot: %w", err)
	}
	return nil
}

func (s *Store) loadFromDisk() error {
	path := s.storagePath()
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pluginstorage: read snapshot: %w", err)
	}
	var snap persistedSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("pluginstorage: decode snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range snap.Records {
		rec := cloneRecord(&snap.Records[i])
		pk := partitionKey{WorkspaceID: rec.WorkspaceID, PluginID: rec.PluginID}
		if s.items[pk] == nil {
			s.items[pk] = make(map[string]*storedRecord)
		}
		s.items[pk][rec.Key] = &rec
	}
	return nil
}

func (s *Store) upsertPG(ctx context.Context, rec *storedRecord) error {
	if s.db == nil {
		return nil
	}
	if dal.ValidateUUID(rec.WorkspaceID) != nil || dal.ValidateUUID(rec.PluginID) != nil || dal.ValidateUUID(rec.WrittenByAgent) != nil || dal.ValidateUUID(rec.ID) != nil {
		return nil
	}
	return s.db.WithWorkspaceTx(ctx, rec.WorkspaceID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO app.plugin_storage (
				id, workspace_id, plugin_install_id, written_by_agent, grade, provenance, suspicion, created_at, wrapped_dek, key_version, body
			) VALUES ($1, $2, $3, $4, $5, ARRAY[$6]::text[], false, $7, $8, $9, $10)
			ON CONFLICT (workspace_id, id) DO UPDATE SET
				written_by_agent = EXCLUDED.written_by_agent,
				grade = EXCLUDED.grade,
				provenance = EXCLUDED.provenance,
				wrapped_dek = EXCLUDED.wrapped_dek,
				key_version = EXCLUDED.key_version,
				body = EXCLUDED.body`,
			rec.ID, rec.WorkspaceID, rec.PluginID, rec.WrittenByAgent, string(rec.Grade), string(rec.Provenance),
			rec.UpdatedAt, rec.WrappedDEK, rec.KeyVersion, rec.Ciphertext,
		)
		return err
	})
}

func (s *Store) deletePG(ctx context.Context, wsID, recordID string) error {
	if s.db == nil || dal.ValidateUUID(wsID) != nil || dal.ValidateUUID(recordID) != nil {
		return nil
	}
	return s.db.WithWorkspaceTx(ctx, wsID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM app.plugin_storage WHERE workspace_id = $1 AND id = $2", wsID, recordID)
		return err
	})
}

func (s *Store) purgePG(ctx context.Context, scope, wsID, pluginID, agentID string) error {
	if s.db == nil || dal.ValidateUUID(wsID) != nil {
		return nil
	}
	return s.db.WithWorkspaceTx(ctx, wsID, func(ctx context.Context, tx pgx.Tx) error {
		switch scope {
		case "plugin":
			if dal.ValidateUUID(pluginID) != nil {
				return nil
			}
			_, err := tx.Exec(ctx, "DELETE FROM app.plugin_storage WHERE workspace_id = $1 AND plugin_install_id = $2", wsID, pluginID)
			return err
		case "agent":
			if dal.ValidateUUID(agentID) != nil {
				return nil
			}
			if pluginID != "" && dal.ValidateUUID(pluginID) == nil {
				_, err := tx.Exec(ctx, "DELETE FROM app.plugin_storage WHERE workspace_id = $1 AND written_by_agent = $2 AND plugin_install_id = $3", wsID, agentID, pluginID)
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM app.plugin_storage WHERE workspace_id = $1 AND written_by_agent = $2", wsID, agentID)
			return err
		case "workspace":
			_, err := tx.Exec(ctx, "DELETE FROM app.plugin_storage WHERE workspace_id = $1", wsID)
			return err
		default:
			return nil
		}
	})
}

func effectiveGrade(runGrade manifest.DataClass) manifest.DataClass {
	switch runGrade {
	case manifest.DataClassC4:
		return manifest.DataClassC4
	case manifest.DataClassC3:
		return manifest.DataClassC3
	default:
		// F-615 MUST 10 / OD-140: NEVER lower than D-C2.
		return manifest.DataClassC2
	}
}

func isValidStoredGrade(g manifest.DataClass) bool {
	return g == manifest.DataClassC2 || g == manifest.DataClassC3 || g == manifest.DataClassC4
}

func resolveQuotaBytes(quotaMB int) int64 {
	if quotaMB <= 0 {
		quotaMB = DefaultQuotaMB
	}
	if quotaMB > MaxQuotaMB {
		quotaMB = MaxQuotaMB
	}
	return int64(quotaMB) * 1024 * 1024
}

func containsSecretLiteral(s string) bool {
	if s == "" {
		return false
	}
	if strings.Contains(s, "-----") && reSecretPEM.MatchString(s) {
		return true
	}
	if reSecretAWS.MatchString(s) || reSecretGH.MatchString(s) || reSecretSK.MatchString(s) {
		return true
	}
	if strings.Contains(s, "eyJ") && reSecretJWT.MatchString(s) {
		return true
	}
	if strings.Contains(s, "://") && reSecretDBURI.MatchString(s) {
		return true
	}
	if strings.ContainsAny(s, " \t\r\n") && reSecretBearer.MatchString(s) {
		return true
	}
	return false
}

func hasSecretFinding(findings []rpc.GuardFinding) bool {
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Category), "secret") {
			return true
		}
	}
	return false
}

func cloneRecord(r *storedRecord) storedRecord {
	cp := *r
	cp.WrappedDEK = append([]byte(nil), r.WrappedDEK...)
	cp.Ciphertext = append([]byte(nil), r.Ciphertext...)
	return cp
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func loadOrCreateLocalKey(dataDir string) ([]byte, error) {
	if dataDir == "" {
		return envelope.GenerateDEK()
	}
	keyPath := filepath.Join(dataDir, localKeyName)
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		if len(raw) != envelope.DEKSize {
			return nil, fmt.Errorf("invalid key length in %s", keyPath)
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, dek, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return dek, nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
