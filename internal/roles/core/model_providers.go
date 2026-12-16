// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
)

const (
	modelProviderDefaultExpiry = 180 * 24 * time.Hour // F-814: 6-month D-85 re-verification cadence
	defaultOpenAIEndpoint      = "https://api.openai.com/v1/chat/completions"
	defaultAnthropicEndpoint   = "https://api.anthropic.com/v1/messages"
)

// ModelProvider represents a registered F-814 LLM or embedding provider connection
// together with its mandatory D-85 terms compliance record. Plaintext API keys are
// NEVER stored here — they reside exclusively inside the isolated keys secret vault.
type ModelProvider struct {
	ID                string `json:"id"`
	Scope             string `json:"scope"` // "platform" | "workspace"
	WorkspaceID       string `json:"workspace_id,omitempty"`
	Kind              string `json:"kind"` // "llm" | "embedding"
	DisplayName       string `json:"display_name"`
	Provider          string `json:"provider"` // "openai_compat" | "anthropic_compat" | "local_mock"
	DefaultModel      string `json:"default_model"`
	EndpointURL       string `json:"endpoint_url,omitempty"`
	SecretID          string `json:"-"` // vault reference only; never exposed to browser
	HasAPIKey         bool   `json:"has_api_key"`
	ZeroDataRetention bool   `json:"zero_data_retention"`
	NoTraining        bool   `json:"no_training"`
	RetentionPolicy   string `json:"retention_policy"`
	Region            string `json:"region"`
	EvidenceURL       string `json:"evidence_url"`
	AllowedMaxGrade   string `json:"allowed_max_grade"`
	ConfirmedAt       string `json:"confirmed_at"`
	ConfirmedBy       string `json:"confirmed_by"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	IsDefault         bool   `json:"is_default"`
	Active            bool   `json:"active"`
	LastTestedAt      string `json:"last_tested_at,omitempty"`
	LastTestOK        *bool  `json:"last_test_ok,omitempty"`
	LastTestError     string `json:"last_test_error,omitempty"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
}

type createModelProviderInput struct {
	Scope             string `json:"scope"` // "platform" | "workspace"
	Kind              string `json:"kind"`  // "llm" | "embedding"
	DisplayName       string `json:"display_name"`
	Provider          string `json:"provider"`
	DefaultModel      string `json:"default_model"`
	EndpointURL       string `json:"endpoint_url"`
	APIKey            string `json:"api_key"`
	ZeroDataRetention bool   `json:"zero_data_retention"`
	NoTraining        bool   `json:"no_training"`
	RetentionPolicy   string `json:"retention_policy"`
	Region            string `json:"region"`
	EvidenceURL       string `json:"evidence_url"`
	AllowedMaxGrade   string `json:"allowed_max_grade"`
	IsDefault         *bool  `json:"is_default"`
	Active            *bool  `json:"active"`
	TestConnection    bool   `json:"test_connection"`
}

func cloneModelProvider(mp *ModelProvider) *ModelProvider {
	if mp == nil {
		return nil
	}
	cp := *mp
	if mp.LastTestOK != nil {
		v := *mp.LastTestOK
		cp.LastTestOK = &v
	}
	return &cp
}

func defaultModelForProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai_compat":
		return "gpt-4o-mini"
	case "anthropic_compat":
		return "claude-sonnet-4-20250514"
	default:
		return "duckduck-local-v1"
	}
}

func defaultEndpointForProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai_compat":
		return defaultOpenAIEndpoint
	case "anthropic_compat":
		return defaultAnthropicEndpoint
	default:
		return ""
	}
}

func extractProviderHost(provider, rawEndpoint string) (string, string, error) {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "local_mock" {
		return "", "", nil
	}
	ep := strings.TrimSpace(rawEndpoint)
	if ep == "" {
		ep = defaultEndpointForProvider(p)
	}
	u, err := url.Parse(ep)
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("유효한 모델 제공자 엔드포인트 주소가 필요해요")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", fmt.Errorf("모델 제공자 연결은 HTTPS(TLS 인증서 검증)만 허용해요 (SR-27)")
	}
	return ep, strings.ToLower(u.Hostname()), nil
}

// validateModelProviderD85 enforces F-814 MUST 1 / MUST NOT 1 before activating any provider.
func validateModelProviderD85(mp *ModelProvider, now time.Time) error {
	if mp == nil {
		return fmt.Errorf("모델 제공자 정보가 비어 있어요")
	}
	prov := strings.ToLower(strings.TrimSpace(mp.Provider))
	switch prov {
	case "local_mock", "openai_compat", "anthropic_compat":
	default:
		return fmt.Errorf("지원하지 않는 모델 제공자 종류예요: %q", mp.Provider)
	}
	kind := strings.ToLower(strings.TrimSpace(mp.Kind))
	if kind != "llm" && kind != "embedding" {
		return fmt.Errorf("제공자 용도는 llm 또는 embedding이어야 해요")
	}
	if strings.EqualFold(strings.TrimSpace(mp.AllowedMaxGrade), "D-C4") {
		return fmt.Errorf("D-C4 비밀 등급은 모델 제공자로 전송할 수 없어요 (F-814)")
	}
	if !mp.ZeroDataRetention || !mp.NoTraining {
		return fmt.Errorf("학습 미사용과 무보존(Zero Data Retention) 조건 확인이 모두 필요해요 (SR-25)")
	}
	if prov == "local_mock" {
		return nil
	}
	if strings.TrimSpace(mp.RetentionPolicy) == "" {
		return fmt.Errorf("보존 기간 정책(retention_policy)을 기록해 주세요 (D-85)")
	}
	if strings.TrimSpace(mp.Region) == "" {
		return fmt.Errorf("데이터 처리 지역(region)을 기록해 주세요 (D-85)")
	}
	evURL := strings.TrimSpace(mp.EvidenceURL)
	if evURL == "" {
		return fmt.Errorf("약관·정책 근거 문서 주소(evidence_url)를 입력해 주세요 (F-814)")
	}
	u, err := url.Parse(evURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("근거 문서 주소(evidence_url)는 유효한 https:// 주소여야 해요")
	}
	if strings.TrimSpace(mp.ConfirmedAt) == "" || strings.TrimSpace(mp.ConfirmedBy) == "" {
		return fmt.Errorf("조건 확인 시각과 확인자 정보가 필요해요 (D-85)")
	}
	if mp.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, mp.ExpiresAt); err == nil && now.After(exp) {
			return fmt.Errorf("조건 기록 재확인 기한(6개월)이 지나 다시 확인이 필요해요 (F-814)")
		}
	}
	return nil
}

func isProviderExpired(mp *ModelProvider, now time.Time) bool {
	if mp == nil || mp.ExpiresAt == "" {
		return false
	}
	exp, err := time.Parse(time.RFC3339, mp.ExpiresAt)
	if err != nil {
		return false
	}
	return now.After(exp)
}

func (s *Server) listModelProvidersForWorkspace(wsID string) []*ModelProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*ModelProvider, 0, len(s.modelProviders))
	for _, mp := range s.modelProviders {
		if mp == nil {
			continue
		}
		if mp.Scope == "platform" || mp.WorkspaceID == wsID {
			out = append(out, cloneModelProvider(mp))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (s *Server) copyModelProvidersForWorkspaceLocked(wsID string) map[string]*ModelProvider {
	out := make(map[string]*ModelProvider)
	for id, mp := range s.modelProviders {
		if mp != nil && (mp.Scope == "platform" || mp.WorkspaceID == wsID) {
			out[id] = cloneModelProvider(mp)
		}
	}
	return out
}

func resolveDefaultModelProvider(wsID string, providers map[string]*ModelProvider, now time.Time) *ModelProvider {
	if len(providers) == 0 {
		return nil
	}
	var candidates []*ModelProvider
	for _, mp := range providers {
		if mp == nil || !mp.Active {
			continue
		}
		if mp.Kind != "" && mp.Kind != "llm" {
			continue
		}
		if mp.Scope != "platform" && mp.WorkspaceID != wsID {
			continue
		}
		if mp.Provider != "local_mock" && isProviderExpired(mp, now) {
			continue
		}
		candidates = append(candidates, mp)
	}
	if len(candidates) == 0 {
		return nil
	}
	// Prefer: 1) workspace default, 2) platform default, 3) workspace active real LLM,
	// 4) platform active real LLM, 5) local_mock.
	score := func(mp *ModelProvider) int {
		sc := 0
		if mp.Provider != "local_mock" {
			sc += 100
		}
		if mp.IsDefault {
			sc += 50
		}
		if mp.Scope == "workspace" && mp.WorkspaceID == wsID {
			sc += 20
		}
		return sc
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		si, sj := score(candidates[i]), score(candidates[j])
		if si != sj {
			return si > sj
		}
		return candidates[i].UpdatedAt > candidates[j].UpdatedAt
	})
	return candidates[0]
}

// syncProviderTypeToEgress keeps egress's D-85 terms registry synchronized with core's active providers.
func (s *Server) syncProviderTypeToEgress(ctx context.Context, providerType string) error {
	if s.egressClient == nil {
		return nil
	}
	pt := strings.ToLower(strings.TrimSpace(providerType))
	if pt == "" || pt == "local_mock" {
		return nil
	}

	now := s.clock().UTC()
	var chosen *ModelProvider
	s.mu.RLock()
	for _, mp := range s.modelProviders {
		if mp == nil || !mp.Active || !strings.EqualFold(mp.Provider, pt) {
			continue
		}
		if isProviderExpired(mp, now) {
			continue
		}
		if chosen == nil || mp.IsDefault || mp.UpdatedAt > chosen.UpdatedAt {
			chosen = cloneModelProvider(mp)
		}
	}
	s.mu.RUnlock()

	if chosen == nil {
		_, err := s.callEgressModelTermsSync(ctx, rpc.ModelProviderTermsSyncReq{
			Provider: pt,
			Active:   false,
		})
		return err
	}

	confirmedAt, err := time.Parse(time.RFC3339, chosen.ConfirmedAt)
	if err != nil {
		confirmedAt = now
	}
	var expiresAt time.Time
	if chosen.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, chosen.ExpiresAt); err == nil {
			expiresAt = exp
		}
	}
	_, err = s.callEgressModelTermsSync(ctx, rpc.ModelProviderTermsSyncReq{
		Provider:          pt,
		ZeroDataRetention: chosen.ZeroDataRetention,
		NoTraining:        chosen.NoTraining,
		RetentionPolicy:   chosen.RetentionPolicy,
		Region:            chosen.Region,
		EvidenceURL:       chosen.EvidenceURL,
		ConfirmedAt:       confirmedAt,
		ConfirmedBy:       chosen.ConfirmedBy,
		AllowedMaxGrade:   chosen.AllowedMaxGrade,
		ExpiresAt:         expiresAt,
		Active:            true,
	})
	return err
}

func (s *Server) syncAllModelProvidersToEgress(ctx context.Context) {
	if s.egressClient == nil {
		return
	}
	for _, pt := range []string{"openai_compat", "anthropic_compat"} {
		_ = s.syncProviderTypeToEgress(ctx, pt)
	}
}

func (s *Server) createModelProviderInternal(ctx context.Context, ra reqAuth, req createModelProviderInput) (*ModelProvider, int, string, string) {
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "workspace"
	}
	if scope != "workspace" && scope != "platform" {
		return nil, http.StatusBadRequest, "invalid_scope", "범위는 workspace 또는 platform이어야 해요."
	}
	if scope == "platform" && !ra.principal.IsInstAdmin {
		return nil, http.StatusForbidden, "admin_required", "플랫폼 모델 제공자는 설치본 관리자만 등록할 수 있어요."
	}
	if scope == "workspace" && !Authorize(ra.role, PermConnectionAdmin) {
		return nil, http.StatusForbidden, "forbidden", "모델 제공자를 등록할 권한이 없어요."
	}

	providerType := strings.ToLower(strings.TrimSpace(req.Provider))
	switch providerType {
	case "openai_compat", "anthropic_compat", "local_mock":
	default:
		return nil, http.StatusBadRequest, "invalid_provider", "제공자 종류는 openai_compat, anthropic_compat, local_mock 중 하나여야 해요."
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "llm"
	}
	if kind != "llm" && kind != "embedding" {
		return nil, http.StatusBadRequest, "invalid_kind", "제공자 용도는 llm 또는 embedding이어야 해요."
	}

	endpointURL, host, err := extractProviderHost(providerType, req.EndpointURL)
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_endpoint", err.Error()
	}

	defaultModel := strings.TrimSpace(req.DefaultModel)
	if defaultModel == "" {
		defaultModel = defaultModelForProvider(providerType)
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		switch providerType {
		case "openai_compat":
			displayName = "OpenAI (" + defaultModel + ")"
		case "anthropic_compat":
			displayName = "Anthropic (" + defaultModel + ")"
		default:
			displayName = "로컬 모의 모델 (local_mock)"
		}
	}

	maxGrade := strings.TrimSpace(req.AllowedMaxGrade)
	if maxGrade == "" {
		maxGrade = "D-C3"
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)
	expStr := ""
	if providerType != "local_mock" {
		expStr = now.Add(modelProviderDefaultExpiry).Format(time.RFC3339)
	}

	wsID := ra.wsID
	if scope == "platform" {
		wsID = ""
	}

	wantActive := true
	if req.Active != nil {
		wantActive = *req.Active
	}
	wantDefault := true
	if req.IsDefault != nil {
		wantDefault = *req.IsDefault
	}
	if kind != "llm" {
		wantDefault = false
	}

	mpID := newCoreID("mp")
	mp := &ModelProvider{
		ID:                mpID,
		Scope:             scope,
		WorkspaceID:       wsID,
		Kind:              kind,
		DisplayName:       displayName,
		Provider:          providerType,
		DefaultModel:      defaultModel,
		EndpointURL:       endpointURL,
		ZeroDataRetention: req.ZeroDataRetention,
		NoTraining:        req.NoTraining,
		RetentionPolicy:   strings.TrimSpace(req.RetentionPolicy),
		Region:            strings.TrimSpace(req.Region),
		EvidenceURL:       strings.TrimSpace(req.EvidenceURL),
		AllowedMaxGrade:   maxGrade,
		ConfirmedAt:       nowStr,
		ConfirmedBy:       ra.principal.AccountID,
		ExpiresAt:         expStr,
		IsDefault:         wantDefault,
		Active:            wantActive,
		CreatedAt:         nowStr,
		UpdatedAt:         nowStr,
	}

	if providerType == "local_mock" {
		mp.ZeroDataRetention = true
		mp.NoTraining = true
		if mp.RetentionPolicy == "" {
			mp.RetentionPolicy = "로컬 메모리 일회성 (외부 전송 없음)"
		}
		if mp.Region == "" {
			mp.Region = "설치한 곳"
		}
		if mp.EvidenceURL == "" {
			mp.EvidenceURL = "local://built-in-mock"
		}
	}

	// F-814 MUST 1 & MUST NOT 1: Refuse incomplete D-85 terms record (even for embedding providers, OD-38!).
	if err := validateModelProviderD85(mp, now); err != nil {
		return nil, http.StatusBadRequest, "terms_incomplete", err.Error()
	}

	// External providers require an API key stored in the isolated keys secret vault (F-812, OD-156).
	apiKey := strings.TrimSpace(req.APIKey)
	if providerType != "local_mock" && apiKey == "" {
		return nil, http.StatusBadRequest, "api_key_required", "외부 모델 제공자는 API 키를 시크릿 저장소에 등록해야 해요."
	}

	if providerType != "local_mock" && apiKey != "" {
		secID := "sec-" + mpID
		mp.SecretID = secID
		mp.HasAPIKey = true
		if s.keysClient != nil {
			storeReq := rpc.StoreSecretReq{
				WorkspaceID:        wsID,
				SecretID:           secID,
				Name:               "model_provider:" + displayName,
				Kind:               "provider_key",
				IsPlatformProvider: scope == "platform",
				AllowedHosts:       []string{host},
				SecretValue:        apiKey,
			}
			if _, err := s.keysClient.StoreSecret(ctx, storeReq); err != nil {
				return nil, http.StatusServiceUnavailable, "secret_store_failed", "API 키를 시크릿 저장소에 저장하지 못했어요: " + err.Error()
			}
		}
		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:      "secret_stored",
			WorkspaceID:    wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"secret_ref:" + secID, "model_provider:" + mpID},
			Result:         "ok",
		})
	}

	// Optional SR-27 TLS connectivity verification before activation (TC-814-2 / TC-814-3).
	if req.TestConnection && providerType != "local_mock" && s.egressClient != nil {
		testResp, testErr := s.callEgressModelTest(ctx, rpc.ModelProviderTestReq{
			WorkspaceID: ra.wsID,
			Provider:    mp.Provider,
			Model:       mp.DefaultModel,
			EndpointURL: mp.EndpointURL,
			SecretID:    mp.SecretID,
		})
		mp.LastTestedAt = s.clock().UTC().Format(time.RFC3339)
		if testErr != nil || testResp == nil || !testResp.OK || !testResp.TLSVerified {
			okFalse := false
			mp.LastTestOK = &okFalse
			if testErr != nil {
				mp.LastTestError = testErr.Error()
			} else if testResp != nil && testResp.ErrorSummary != "" {
				mp.LastTestError = testResp.ErrorSummary
			} else {
				mp.LastTestError = "모델 제공자 HTTPS 연결 시험에 실패했어요."
			}
			// F-814: Never enable provider when TLS/connection test fails!
			mp.Active = false
			mp.IsDefault = false
		} else {
			okTrue := true
			mp.LastTestOK = &okTrue
			mp.LastTestError = ""
		}
	}

	s.mu.Lock()
	if mp.IsDefault && mp.Active && mp.Kind == "llm" {
		for _, other := range s.modelProviders {
			if other != nil && other.Scope == mp.Scope && other.WorkspaceID == mp.WorkspaceID && other.Kind == "llm" {
				other.IsDefault = false
			}
		}
	}
	s.modelProviders[mpID] = mp
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if err := s.syncProviderTypeToEgress(ctx, mp.Provider); err != nil && mp.Active {
		// Fail closed: if egress rejected D-85 terms sync, keep provider inactive.
		s.mu.Lock()
		if cur := s.modelProviders[mpID]; cur != nil {
			cur.Active = false
			cur.IsDefault = false
			cur.LastTestError = "egress 약관 동기화 실패: " + err.Error()
			_ = s.saveSnapshotLocked()
		}
		s.mu.Unlock()
		return nil, http.StatusBadRequest, "terms_sync_failed", err.Error()
	}

	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "model_provider_changed",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"model_provider:" + mpID, "provider:" + mp.Provider},
		Result:         "ok",
	})
	s.persistState()
	return cloneModelProvider(mp), http.StatusCreated, "", ""
}

// --- HTTP Handlers for /api/v1/model-providers* (F-814) ---

func (s *Server) handleListModelProviders(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": s.listModelProvidersForWorkspace(ra.wsID),
	})
}

func (s *Server) handleCreateModelProvider(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req createModelProviderInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	mp, status, code, msg := s.createModelProviderInternal(r.Context(), ra, req)
	if code != "" {
		writeError(w, status, code, msg)
		return
	}
	writeJSON(w, status, mp)
}

func (s *Server) handleTestModelProvider(w http.ResponseWriter, r *http.Request, ra reqAuth, mpID string) {
	var req struct {
		ActivateOnSuccess bool `json:"activate_on_success"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}

	s.mu.RLock()
	raw := s.modelProviders[mpID]
	var mp *ModelProvider
	if raw != nil && (raw.Scope == "platform" || raw.WorkspaceID == ra.wsID) {
		mp = cloneModelProvider(raw)
	}
	s.mu.RUnlock()

	if mp == nil {
		writeError(w, http.StatusNotFound, "not_found", "모델 제공자를 찾을 수 없어요.")
		return
	}
	if mp.Scope == "platform" && !ra.principal.IsInstAdmin {
		writeError(w, http.StatusForbidden, "admin_required", "플랫폼 모델 제공자 시험은 설치본 관리자만 할 수 있어요.")
		return
	}
	if mp.Scope == "workspace" && !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}

	var testResp *rpc.ModelProviderTestResp
	var testErr error
	if mp.Provider == "local_mock" {
		testResp = &rpc.ModelProviderTestResp{OK: true, TLSVerified: true, StatusCode: http.StatusOK, LatencyMs: 1}
	} else if s.egressClient == nil {
		testErr = fmt.Errorf("egress 서비스에 연결할 수 없어 모델 연결을 시험할 수 없어요")
	} else {
		testResp, testErr = s.callEgressModelTest(r.Context(), rpc.ModelProviderTestReq{
			WorkspaceID: ra.wsID,
			Provider:    mp.Provider,
			Model:       mp.DefaultModel,
			EndpointURL: mp.EndpointURL,
			SecretID:    mp.SecretID,
		})
	}

	ok := testErr == nil && testResp != nil && testResp.OK && testResp.TLSVerified
	errSummary := ""
	statusCode := 0
	latencyMs := int64(0)
	tlsVerified := false
	if testResp != nil {
		statusCode = testResp.StatusCode
		latencyMs = testResp.LatencyMs
		tlsVerified = testResp.TLSVerified
		errSummary = testResp.ErrorSummary
	}
	if testErr != nil {
		errSummary = testErr.Error()
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	s.mu.Lock()
	cur := s.modelProviders[mpID]
	if cur != nil {
		cur.LastTestedAt = nowStr
		okVal := ok
		cur.LastTestOK = &okVal
		cur.LastTestError = errSummary
		if !ok {
			// F-814: Never keep provider active when TLS / connection test fails.
			cur.Active = false
			cur.IsDefault = false
		} else if req.ActivateOnSuccess && validateModelProviderD85(cur, now) == nil {
			cur.Active = true
		}
		cur.UpdatedAt = nowStr
		mp = cloneModelProvider(cur)
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	_ = s.syncProviderTypeToEgress(r.Context(), mp.Provider)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            ok,
		"tls_verified":  tlsVerified,
		"status_code":   statusCode,
		"latency_ms":    latencyMs,
		"error_summary": errSummary,
		"provider":      mp,
	})
}

func (s *Server) handleUpdateModelProvider(w http.ResponseWriter, r *http.Request, ra reqAuth, mpID string) {
	var req struct {
		DisplayName       *string `json:"display_name"`
		DefaultModel      *string `json:"default_model"`
		EndpointURL       *string `json:"endpoint_url"`
		APIKey            *string `json:"api_key"`
		ZeroDataRetention *bool   `json:"zero_data_retention"`
		NoTraining        *bool   `json:"no_training"`
		RetentionPolicy   *string `json:"retention_policy"`
		Region            *string `json:"region"`
		EvidenceURL       *string `json:"evidence_url"`
		AllowedMaxGrade   *string `json:"allowed_max_grade"`
		ReconfirmTerms    bool    `json:"reconfirm_terms"`
		IsDefault         *bool   `json:"is_default"`
		Active            *bool   `json:"active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.RLock()
	existing := s.modelProviders[mpID]
	var mp *ModelProvider
	if existing != nil && (existing.Scope == "platform" || existing.WorkspaceID == ra.wsID) {
		mp = cloneModelProvider(existing)
	}
	s.mu.RUnlock()

	if mp == nil {
		writeError(w, http.StatusNotFound, "not_found", "모델 제공자를 찾을 수 없어요.")
		return
	}
	if mp.Scope == "platform" && !ra.principal.IsInstAdmin {
		writeError(w, http.StatusForbidden, "admin_required", "플랫폼 모델 제공자 수정은 설치본 관리자만 할 수 있어요.")
		return
	}
	if mp.Scope == "workspace" && !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	if req.DisplayName != nil && strings.TrimSpace(*req.DisplayName) != "" {
		mp.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.DefaultModel != nil && strings.TrimSpace(*req.DefaultModel) != "" {
		mp.DefaultModel = strings.TrimSpace(*req.DefaultModel)
	}
	host := ""
	if req.EndpointURL != nil {
		ep, h, err := extractProviderHost(mp.Provider, *req.EndpointURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_endpoint", err.Error())
			return
		}
		mp.EndpointURL = ep
		host = h
	} else if mp.Provider != "local_mock" {
		_, h, err := extractProviderHost(mp.Provider, mp.EndpointURL)
		if err == nil {
			host = h
		}
	}
	termsChanged := false
	if req.ZeroDataRetention != nil {
		mp.ZeroDataRetention = *req.ZeroDataRetention
		termsChanged = true
	}
	if req.NoTraining != nil {
		mp.NoTraining = *req.NoTraining
		termsChanged = true
	}
	if req.RetentionPolicy != nil {
		mp.RetentionPolicy = strings.TrimSpace(*req.RetentionPolicy)
		termsChanged = true
	}
	if req.Region != nil {
		mp.Region = strings.TrimSpace(*req.Region)
		termsChanged = true
	}
	if req.EvidenceURL != nil {
		mp.EvidenceURL = strings.TrimSpace(*req.EvidenceURL)
		termsChanged = true
	}
	if req.AllowedMaxGrade != nil && strings.TrimSpace(*req.AllowedMaxGrade) != "" {
		mp.AllowedMaxGrade = strings.TrimSpace(*req.AllowedMaxGrade)
		termsChanged = true
	}
	if termsChanged || req.ReconfirmTerms {
		mp.ConfirmedAt = nowStr
		mp.ConfirmedBy = ra.principal.AccountID
		if mp.Provider != "local_mock" {
			mp.ExpiresAt = now.Add(modelProviderDefaultExpiry).Format(time.RFC3339)
		}
	}
	if req.Active != nil {
		mp.Active = *req.Active
	}
	if req.IsDefault != nil {
		mp.IsDefault = *req.IsDefault
	}

	if mp.Active {
		if err := validateModelProviderD85(mp, now); err != nil {
			writeError(w, http.StatusBadRequest, "terms_incomplete", err.Error())
			return
		}
		if mp.Provider != "local_mock" && !mp.HasAPIKey && (req.APIKey == nil || strings.TrimSpace(*req.APIKey) == "") {
			writeError(w, http.StatusBadRequest, "api_key_required", "활성화하려면 API 키가 등록되어 있어야 해요.")
			return
		}
	}

	if req.APIKey != nil && strings.TrimSpace(*req.APIKey) != "" && mp.Provider != "local_mock" {
		secID := mp.SecretID
		if secID == "" {
			secID = "sec-" + mp.ID
		}
		if s.keysClient != nil {
			if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
				WorkspaceID:        mp.WorkspaceID,
				SecretID:           secID,
				Name:               "model_provider:" + mp.DisplayName,
				Kind:               "provider_key",
				IsPlatformProvider: mp.Scope == "platform",
				AllowedHosts:       []string{host},
				SecretValue:        strings.TrimSpace(*req.APIKey),
			}); err != nil {
				writeError(w, http.StatusServiceUnavailable, "secret_store_failed", "새 API 키 저장에 실패했어요: "+err.Error())
				return
			}
		}
		mp.SecretID = secID
		mp.HasAPIKey = true
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "secret_stored",
			WorkspaceID:    mp.WorkspaceID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"secret_ref:" + secID, "model_provider:" + mp.ID},
			Result:         "ok",
		})
	}

	mp.UpdatedAt = nowStr
	s.mu.Lock()
	if mp.IsDefault && mp.Active && mp.Kind == "llm" {
		for id, other := range s.modelProviders {
			if other != nil && id != mp.ID && other.Scope == mp.Scope && other.WorkspaceID == mp.WorkspaceID && other.Kind == "llm" {
				other.IsDefault = false
			}
		}
	}
	s.modelProviders[mp.ID] = mp
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if err := s.syncProviderTypeToEgress(r.Context(), mp.Provider); err != nil && mp.Active {
		writeError(w, http.StatusBadRequest, "terms_sync_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "model_provider_changed",
		WorkspaceID:    mp.WorkspaceID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"model_provider:" + mp.ID, "provider:" + mp.Provider},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, cloneModelProvider(mp))
}

func (s *Server) handleDeleteModelProvider(w http.ResponseWriter, r *http.Request, ra reqAuth, mpID string) {
	s.mu.Lock()
	existing := s.modelProviders[mpID]
	if existing == nil || (existing.Scope != "platform" && existing.WorkspaceID != ra.wsID) {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "모델 제공자를 찾을 수 없어요.")
		return
	}
	if existing.Scope == "platform" && !ra.principal.IsInstAdmin {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "admin_required", "플랫폼 모델 제공자 삭제는 설치본 관리자만 할 수 있어요.")
		return
	}
	if existing.Scope == "workspace" && !Authorize(ra.role, PermConnectionAdmin) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden", "모델 제공자를 삭제할 권한이 없어요.")
		return
	}
	removed := cloneModelProvider(existing)
	s.mu.Unlock()

	targetWS := removed.WorkspaceID
	if targetWS == "" {
		targetWS = ra.wsID
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: targetWS,
		AssetKind:   "model_provider",
		Table:       "app.model_provider",
		RecordID:    mpID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	if removed.SecretID != "" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "secret_destroyed",
			WorkspaceID:    removed.WorkspaceID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"secret_ref:" + removed.SecretID, "model_provider:" + mpID},
			Result:         "ok",
		})
	}

	_ = s.syncProviderTypeToEgress(r.Context(), removed.Provider)

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "model_provider_removed",
		WorkspaceID:    removed.WorkspaceID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"model_provider:" + mpID, "provider:" + removed.Provider},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": mpID})
}
