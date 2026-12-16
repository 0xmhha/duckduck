// SPDX-License-Identifier: AGPL-3.0-only
// Package core marketplace_ops implements all PR-E Marketplace HTTP handlers and rich F-640/627/671 DTOs:
//   - F-640/F-641: Filtered/sorted/Bayesian marketplace search + installed tab + OD-153 collision flags
//   - F-623/F-624/F-627: Custom plugin verification endpoint + 8-section VerificationReport DTO
//   - F-650: Hardened workspace install (no_isolation, digest, compat, dependencies, audit ok/denied/error)
//   - F-651: Granular per-agent consent GET/POST/DELETE (digest check, F-805 re-auth on widen, immediate revoke)
//   - F-652: Uninstall impact preview + full cleanup (active runs, agent revisions, secrets, D-71 purge, report)
//   - F-660: Multi-version update evaluation/apply/defer + auto-update preference
//   - F-663: Custom market add (mandatory fingerprint + no_isolation + remote fetch), remove (OD-60 pause),
//     sync, key-rotation confirmation, and separate official market vs official recall settings (OD-142/145)
//   - F-615: Per-plugin secret binding management
//   - F-670/F-671: Rating eligibility check, GP-9 PII-masking submit (zero account_id leak), and delete
package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/marketplace"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// --- F-641 Filtered / Ranked Marketplace Listing ---

func (s *Server) handleGetMarketplaceV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	q := r.URL.Query()
	minRatings, _ := strconv.Atoi(strings.TrimSpace(q.Get("min_ratings")))
	sq := marketplace.SearchQuery{
		Query:              strings.TrimSpace(q.Get("q")),
		Slot:               manifest.Slot(strings.TrimSpace(q.Get("slot"))),
		Kind:               manifest.BlockKind(strings.TrimSpace(q.Get("kind"))),
		Market:             strings.TrimSpace(q.Get("market")),
		Category:           strings.TrimSpace(q.Get("category")),
		NoNetwork:          strings.EqualFold(q.Get("no_network"), "true"),
		NoPayment:          strings.EqualFold(q.Get("no_payment"), "true"),
		NoExternalOperator: strings.EqualFold(q.Get("no_external_operator"), "true"),
		MinRatings:         minRatings,
		Sort:               strings.TrimSpace(q.Get("sort")),
		IncludeDeprecated:  strings.EqualFold(q.Get("include_deprecated"), "true"),
		InstalledOnly:      strings.EqualFold(q.Get("installed_only"), "true"),
	}
	if sq.Query != "" {
		// F-641 MUST 8: strictly anonymous numeric search_count (NEVER store query text or account_id!).
		_, _ = s.usageMeter.Record(ra.wsID, "search_count", 1)
	}

	results, err := s.marketSvc.SearchPlugins(ra.wsID, sq)
	if errors.Is(err, marketplace.ErrRevocationFeedStale) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"code":              "catalog_unavailable",
			"error":             "catalog_unavailable",
			"message":           "지금 찾을 수 없어요. 회수 목록을 확인한 뒤 다시 시도해 주세요.",
			"revocation_stale":  true,
			"installed_plugins": s.listInstalledMarketplaceDTOs(ra.wsID),
			"custom_markets":    s.listCustomMarketDTOs(),
			"market_settings":   s.marketSvc.GetMarketSettings(),
		})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marketplace_search_failed", err.Error())
		return
	}

	browseDTOs := s.mapPluginSliceToDTOs(ra.wsID, results)
	installedDTOs := s.listInstalledMarketplaceDTOs(ra.wsID)
	writeJSON(w, http.StatusOK, map[string]any{
		"plugins":           browseDTOs,
		"installed_plugins": installedDTOs,
		"custom_markets":    s.listCustomMarketDTOs(),
		"market_settings":   s.marketSvc.GetMarketSettings(),
	})
}

func (s *Server) listInstalledMarketplaceDTOs(wsID string) []MarketPluginDTO {
	installs := s.marketSvc.InstalledPlugins(wsID)
	seen := make(map[string]bool, len(installs))
	var list []*marketplace.CatalogPlugin
	for _, inst := range installs {
		key := inst.MarketName + "|" + inst.PluginID
		if seen[key] {
			continue
		}
		seen[key] = true
		if p, ok := s.marketSvc.GetPluginVersion(inst.MarketName, inst.PluginID, inst.Version); ok && p != nil {
			list = append(list, p)
		} else if p, ok := s.marketSvc.GetPlugin(inst.PluginID); ok && p != nil {
			list = append(list, p)
		}
	}
	return s.mapPluginSliceToDTOs(wsID, list)
}

func (s *Server) mapPluginSliceToDTOs(wsID string, list []*marketplace.CatalogPlugin) []MarketPluginDTO {
	installs := s.marketSvc.InstalledPlugins(wsID)
	installedMap := make(map[string]*marketplace.PluginInstall, len(installs))
	for _, inst := range installs {
		installedMap[inst.PluginID] = inst
	}
	officialCollisions := s.marketSvc.ScanOfficialNameCollisions(wsID)

	out := make([]MarketPluginDTO, 0, len(list))
	for _, p := range list {
		if p == nil {
			continue
		}
		inst := installedMap[p.Manifest.ID]
		installed := inst != nil
		agentIDs := s.marketSvc.InstalledAgentIDs(wsID, p.Manifest.ID)
		dto := s.mapToMarketDTORich(wsID, p, installed, inst, agentIDs, officialCollisions)
		out = append(out, dto)
	}
	return out
}

// --- F-623 / F-624 / F-627 Verification Route ---

func (s *Server) handleVerifyPlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		RawManifest  json.RawMessage `json:"raw_manifest"`
		Manifest     *manifest.Manifest `json:"manifest,omitempty"`
		MarketName   string          `json:"market_name"`
		ListingCopy  string          `json:"listing_copy,omitempty"`
		Register     bool            `json:"register,omitempty"`
		RawPackage   []byte          `json:"raw_package,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var m manifest.Manifest
	if len(req.RawManifest) > 0 {
		parsed, _, valErrs := manifest.ParseAndValidateRaw(req.RawManifest, manifest.ValidateOptions{
			CustomMarket:           req.MarketName != "" && req.MarketName != marketplace.OfficialMarketName,
			M0Strict:               true,
			AllowPlatformNamespace: false,
		})
		if len(valErrs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"code":   "ERR_MANIFEST_INVALID",
				"error":  "ERR_MANIFEST_INVALID",
				"errors": valErrs,
			})
			return
		}
		m = *parsed
	} else if req.Manifest != nil {
		m = *req.Manifest
	} else {
		writeError(w, http.StatusBadRequest, "manifest_required", "검증할 manifest가 필요해요.")
		return
	}
	marketName := strings.TrimSpace(req.MarketName)
	if marketName == "" {
		marketName = "custom"
	}
	in := marketplace.VerifyPluginInput{
		Manifest:    m,
		MarketName:  marketName,
		WorkspaceID: ra.wsID,
		ListingCopy: req.ListingCopy,
		RawPackage:  req.RawPackage,
	}
	if req.Register {
		if !ra.principal.IsInstAdmin {
			s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "marketplace:register_custom")
			writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 지정 마켓 플러그인을 등록할 수 있어요.")
			return
		}
		cp, rep, err := s.marketSvc.RegisterCustomPlugin(r.Context(), in, req.RawPackage)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"code":    "verification_failed",
				"error":   "verification_failed",
				"message": err.Error(),
				"report":  rep,
			})
			return
		}
		s.persistState()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "install_check_completed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"plugin:" + cp.Manifest.ID + "@" + cp.MarketName},
			Result:         "ok",
		})
		writeJSON(w, http.StatusCreated, map[string]any{"registered": true, "report": rep})
		return
	}
	rep, err := s.marketSvc.VerifyPlugin(r.Context(), in)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"code":    "verification_failed",
			"error":   "verification_failed",
			"message": err.Error(),
			"report":  rep,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passed": rep.Passed, "report": rep})
}

// --- F-650 Hardened Workspace Install ---

func (s *Server) handleInstallPluginV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	if acct, ok := s.authSvc.GetAccount(ra.principal.AccountID); ok && acct != nil && !acct.EmailVerified {
		writeError(w, http.StatusForbidden, "email_not_verified", "이메일 인증을 마친 뒤 플러그인을 설치할 수 있어요.")
		return
	}
	var req struct {
		PluginID                string              `json:"plugin_id"`
		MarketName              string              `json:"market_name,omitempty"`
		Version                 string              `json:"version,omitempty"`
		AgentID                 string              `json:"agent_id,omitempty"`
		Consented               bool                `json:"consented"`
		GrantedOptionalPerms    []string            `json:"granted_optional_perms,omitempty"`
		GrantedConnectionScopes map[string][]string `json:"granted_connection_scopes,omitempty"`
		PermissionSummaryDigest string              `json:"permission_summary_digest,omitempty"`
		PackageBytes            []byte              `json:"package_bytes,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.AgentID != "" {
		if _, ok := s.getWorkspaceAgent(ra.wsID, req.AgentID); !ok {
			writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
			return
		}
	}

	res, err := s.marketSvc.InstallPluginDetailed(r.Context(), marketplace.InstallOptions{
		WorkspaceID:  ra.wsID,
		MarketName:   strings.TrimSpace(req.MarketName),
		PluginID:     strings.TrimSpace(req.PluginID),
		Version:      strings.TrimSpace(req.Version),
		AgentID:      strings.TrimSpace(req.AgentID),
		Consented:    req.Consented,
		PackageBytes: req.PackageBytes,
	})
	if err != nil {
		status := http.StatusBadRequest
		auditResult := "error"
		targetRefs := []string{"plugin:" + req.PluginID}
		switch {
		case errors.Is(err, marketplace.ErrPluginNotFound):
			status = http.StatusNotFound
		case errors.Is(err, marketplace.ErrPluginRevoked), errors.Is(err, marketplace.ErrIsolationRequired):
			status = http.StatusForbidden
			auditResult = "denied"
		case errors.Is(err, marketplace.ErrPackageDigestMismatch):
			status = http.StatusConflict
			auditResult = "denied"
			targetRefs = append(targetRefs, "auto_report_candidate")
		}
		// F-650 MUST 6: Audit ALL install outcomes (ok, denied, error)!
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "plugin_installed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     targetRefs,
			Result:         auditResult,
		})
		writeError(w, status, "install_failed", err.Error())
		return
	}

	// If granular consent options were provided alongside agent_id, record granular D-65 consent!
	if req.AgentID != "" && req.Consented {
		if _, _, cErr := s.marketSvc.GrantOrUpdateConsent(marketplace.ConsentInput{
			WorkspaceID:             ra.wsID,
			AgentID:                 req.AgentID,
			PluginID:                res.Install.PluginID,
			MarketName:              res.Install.MarketName,
			Version:                 res.Install.Version,
			GrantedOptionalPerms:    req.GrantedOptionalPerms,
			GrantedConnectionScopes: req.GrantedConnectionScopes,
			ConsentedBy:             ra.principal.AccountID,
			PermissionSummaryDigest: req.PermissionSummaryDigest,
		}); cErr != nil {
			writeError(w, http.StatusConflict, "consent_failed", cErr.Error())
			return
		}
	}

	_, _ = s.usageMeter.Record(ra.wsID, "install_count", 1)
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "plugin_installed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"plugin:" + res.Install.PluginID + "@" + res.Install.Version},
		Result:         "ok",
	})
	if res.VerificationReport != nil && res.Install.MarketName != marketplace.OfficialMarketName {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "install_check_completed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"plugin:" + res.Install.PluginID + "@" + res.Install.MarketName},
			Result:         "ok",
		})
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"installed":    true,
		"install":      res.Install,
		"dependencies": res.Dependencies,
		"report":       res.VerificationReport,
	})
}

// --- F-651 Granular Per-Agent Consent (GET / POST / DELETE) ---

func (s *Server) handleListConsents(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	q := r.URL.Query()
	consents := s.marketSvc.ListConsents(ra.wsID, strings.TrimSpace(q.Get("agent_id")), strings.TrimSpace(q.Get("plugin_id")))
	if consents == nil {
		consents = []*marketplace.PluginConsent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"consents": consents})
}

func (s *Server) handleGrantOrUpdateConsent(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		AgentID                 string              `json:"agent_id"`
		PluginID                string              `json:"plugin_id"`
		MarketName              string              `json:"market_name,omitempty"`
		Version                 string              `json:"version,omitempty"`
		GrantedScopes           []string            `json:"granted_scopes,omitempty"`
		GrantedOptionalPerms    []string            `json:"granted_optional_perms,omitempty"`
		GrantedConnectionScopes map[string][]string `json:"granted_connection_scopes,omitempty"`
		PermissionSummaryDigest string              `json:"permission_summary_digest,omitempty"`
		ReauthToken             string              `json:"reauth_token,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, req.AgentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	// Pre-check whether this update widens an existing consent (F-651 MUST 4).
	existing := s.marketSvc.ListConsents(ra.wsID, req.AgentID, req.PluginID)
	var prev *marketplace.PluginConsent
	if len(existing) > 0 && existing[0].Status == "active" {
		prev = existing[0]
	}
	candidate := &marketplace.PluginConsent{
		GrantedScopes:           req.GrantedScopes,
		GrantedOptionalPerms:    req.GrantedOptionalPerms,
		GrantedConnectionScopes: req.GrantedConnectionScopes,
	}
	if prev != nil && marketplace.IsConsentWidening(prev, candidate) {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "plugin_consent_widen",
			TargetID:    req.AgentID + ":" + req.PluginID,
			WorkspaceID: ra.wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "플러그인 권한을 넓히려면 본인 재확인이 필요해요.")
			return
		}
	}

	consent, widened, err := s.marketSvc.GrantOrUpdateConsent(marketplace.ConsentInput{
		WorkspaceID:             ra.wsID,
		AgentID:                 req.AgentID,
		PluginID:                req.PluginID,
		MarketName:              req.MarketName,
		Version:                 req.Version,
		GrantedScopes:           req.GrantedScopes,
		GrantedOptionalPerms:    req.GrantedOptionalPerms,
		GrantedConnectionScopes: req.GrantedConnectionScopes,
		ConsentedBy:             ra.principal.AccountID,
		PermissionSummaryDigest: req.PermissionSummaryDigest,
	})
	if err != nil {
		status := http.StatusBadRequest
		code := "consent_failed"
		if errors.Is(err, marketplace.ErrConsentSummaryStale) {
			status = http.StatusConflict
			code = "consent_summary_stale"
		}
		writeError(w, status, code, err.Error())
		return
	}

	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(r.Context(), req.PluginID)
	}
	if widened {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "plugin_permission_expanded",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + req.AgentID, "plugin:" + req.PluginID},
			Result:         "ok",
		})
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"consent": consent, "widened": widened})
}

func (s *Server) handleRevokeConsent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, pluginID string) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	// F-651 MUST 5: Immediate withdrawal WITHOUT re-auth!
	s.marketSvc.RevokeConsent(ra.wsID, agentID, pluginID)
	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(r.Context(), pluginID)
	}

	// Disable affected blocks on this agent and pause if required slot/guard loses consent (F-651).
	agentPaused := false
	s.mu.Lock()
	if ag := s.agents[agentID]; ag != nil && ag.WorkspaceID == ra.wsID {
		refs := make([]marketplace.AgentBlockRef, 0, len(ag.Blocks))
		for _, b := range ag.Blocks {
			refs = append(refs, marketplace.AgentBlockRef{
				ID:           b.ID,
				PluginID:     b.PluginID,
				PluginDigest: b.PluginDigest,
				Kind:         manifest.BlockKind(b.Kind),
				Slot:         manifest.Slot(b.Slot),
				Enabled:      b.Enabled,
			})
		}
		mustPause, disabledIDs, _ := marketplace.EvaluateRevocationPause(refs, pluginID, "")
		disSet := make(map[string]bool, len(disabledIDs))
		for _, id := range disabledIDs {
			disSet[id] = true
		}
		for i := range ag.Blocks {
			if ag.Blocks[i].PluginID == pluginID || disSet[ag.Blocks[i].ID] {
				ag.Blocks[i].Enabled = false
			}
		}
		if mustPause && ag.State == "active" {
			ag.State = "paused"
			agentPaused = true
		}
		ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if agentPaused {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			AgentID:     agentID,
			EventKind:   "agent_stopped_non_revocation",
			Title:       "플러그인 권한 철회로 에이전트가 멈췄어요",
			Body:        fmt.Sprintf("플러그인 %s의 권한 동의가 철회되어 해당 에이전트를 일시 정지했어요.", pluginID),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "agent_paused": agentPaused})
}

// --- F-652 Uninstall Impact Preview & Full Cleanup ---

func (s *Server) handleUninstallImpact(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	pluginID := strings.TrimSpace(r.URL.Query().Get("plugin_id"))
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "plugin_id_required", "plugin_id를 입력해 주세요.")
		return
	}
	s.mu.RLock()
	affectedAgents := make([]map[string]string, 0)
	affectedIDs := make(map[string]bool)
	for _, ag := range s.agents {
		if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
			continue
		}
		for _, b := range ag.Blocks {
			if b.PluginID == pluginID {
				affectedAgents = append(affectedAgents, map[string]string{
					"id":         ag.ID,
					"agent_id":   ag.ID,
					"name":       ag.Name,
					"agent_name": ag.Name,
				})
				affectedIDs[ag.ID] = true
				break
			}
		}
	}
	activeRuns := 0
	for _, rn := range s.runs {
		if rn != nil && rn.WorkspaceID == ra.wsID && affectedIDs[rn.AgentID] && (rn.Status == "running" || rn.Status == "waiting_approval") {
			activeRuns++
		}
	}
	linkedConns := 0
	for _, c := range s.connections {
		if c != nil && c.WorkspaceID == ra.wsID && c.PluginID == pluginID {
			linkedConns++
		}
	}
	s.mu.RUnlock()

	bindings := s.marketSvc.ListWorkspaceSecretBindings(ra.wsID)
	for _, b := range bindings {
		if b.PluginID == pluginID {
			linkedConns++
		}
	}

	var extNotice, dataHandling, privacyURL string
	if p, ok := s.marketSvc.GetPlugin(pluginID); ok && p != nil {
		dataHandling = p.Manifest.DataHandling
		privacyURL = p.Manifest.PrivacyPolicyURL
		if p.Manifest.Runtime == manifest.RuntimeRemoteMCP || len(p.Manifest.Permissions.NetworkDestinations) > 0 {
			extNotice = "이미 외부 서비스나 외부 운영자 서버로 전송된 데이터는 DuckDuck이 지울 수 없어요."
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"plugin_id":            pluginID,
		"affected_agents":      affectedAgents,
		"active_runs":          activeRuns,
		"active_runs_count":    activeRuns,
		"linked_connections":   linkedConns,
		"storage_item_count":   0,
		"storage_items_count":  0,
		"external_data_notice": extNotice,
		"cannot_delete_notice": extNotice,
		"data_handling":        dataHandling,
		"privacy_policy_url":   privacyURL,
	})
}

func (s *Server) handleUninstallPluginV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		PluginID      string `json:"plugin_id"`
		MarketName    string `json:"market_name,omitempty"`
		ActiveRunMode string `json:"active_run_mode,omitempty"` // stop_now | wait_finish
		KeepStorage   bool   `json:"keep_storage,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	pluginID := strings.TrimSpace(req.PluginID)
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "plugin_id_required", "plugin_id가 필요해요.")
		return
	}

	// Capture external data notice before removal.
	cannotDelete := []string{}
	if p, ok := s.marketSvc.GetPlugin(pluginID); ok && p != nil {
		if p.Manifest.Runtime == manifest.RuntimeRemoteMCP || len(p.Manifest.Permissions.NetworkDestinations) > 0 {
			msg := "이미 외부 서비스로 전송된 데이터는 DuckDuck이 지울 수 없어요."
			if p.Manifest.PrivacyPolicyURL != "" {
				msg += " (" + p.Manifest.PrivacyPolicyURL + ")"
			}
			cannotDelete = append(cannotDelete, msg)
		}
	}

	// Step 1: Identify affected agents and optionally stop active runs.
	var affectedAgents []string
	var affectedAgentIDs []string
	s.mu.RLock()
	for _, ag := range s.agents {
		if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
			continue
		}
		for _, b := range ag.Blocks {
			if b.PluginID == pluginID {
				affectedAgents = append(affectedAgents, ag.Name)
				affectedAgentIDs = append(affectedAgentIDs, ag.ID)
				break
			}
		}
	}
	s.mu.RUnlock()

	if strings.EqualFold(req.ActiveRunMode, "stop_now") && s.engineClient != nil {
		for _, agID := range affectedAgentIDs {
			_, _ = s.callEngineEmergencyStop(r.Context(), rpc.EmergencyStopReq{
				WorkspaceID: ra.wsID,
				AgentID:     agID,
				Reason:      "plugin_uninstalled",
			})
		}
	}

	// Step 2 (F-652 MUST 2): Remove orphan plugin blocks from affected agents & mint new immutable AgentRevisions!
	nowStr := s.clock().UTC().Format(time.RFC3339)
	s.mu.Lock()
	for _, agID := range affectedAgentIDs {
		ag := s.agents[agID]
		if ag == nil {
			continue
		}
		kept := make([]RuntimeBlock, 0, len(ag.Blocks))
		for _, b := range ag.Blocks {
			if b.PluginID != pluginID {
				kept = append(kept, b)
			}
		}
		ag.Blocks = kept
		nextNum := nextRevisionNumber(ag.Revisions)
		revID := newCoreID("rev")
		brainHash := ""
		if curRev, ok := findRevision(ag.Revisions, ag.LiveRevisionID); ok {
			brainHash = curRev.BrainHash
		}
		hash := ComputeRevisionHash(nextNum, brainHash, kept)
		for i := range ag.Revisions {
			if ag.Revisions[i].Label == "live" {
				ag.Revisions[i].Label = "archived"
			}
		}
		ag.Revisions = append([]AgentRevision{{
			ID:             revID,
			RevisionNumber: nextNum,
			Label:          "live",
			Labels:         []string{"live", "latest"},
			BrainVersion:   ag.LiveBrainVersion,
			BrainHash:      brainHash,
			Blocks:         append([]RuntimeBlock(nil), kept...),
			ContentHash:    hash,
			CreatedAt:      nowStr,
			Summary:        "플러그인 삭제 반영: " + pluginID,
		}}, ag.Revisions...)
		ag.LiveRevisionID = revID
		ag.LiveRevisionNumber = nextNum
		ag.LatestRevisionID = revID
		ag.UpdatedAt = nowStr
	}
	s.mu.Unlock()

	// Step 3 (F-652 MUST 4/5): Disconnect secret bindings, destroy secrets, revoke surrogates, purge D-71 storage!
	pendingCleanup := []string{}
	bindings := s.marketSvc.BeginDisconnectSecretBindings(ra.wsID, pluginID, "")
	allSecretsDeleted := true
	for _, b := range bindings {
		if b.SecretRef != "" {
			_, _ = s.callEgressRevokeSurrogates(r.Context(), rpc.RevokeSurrogateReq{
				WorkspaceID: ra.wsID,
				PluginID:    pluginID,
				SecretID:    b.SecretRef,
				Reason:      "plugin_uninstalled",
			})
			if s.keysClient != nil {
				if err := s.keysClient.DeleteSecret(r.Context(), rpc.DeleteSecretReq{
					WorkspaceID: ra.wsID,
					SecretID:    b.SecretRef,
				}); err != nil {
					allSecretsDeleted = false
					pendingCleanup = append(pendingCleanup, "secret_binding:"+b.ItemID)
				}
			}
		}
	}
	if allSecretsDeleted {
		s.marketSvc.CompleteDisconnectSecretBindings(ra.wsID, pluginID, "")
	}

	if !req.KeepStorage {
		_, _ = s.callEnginePurgePluginStorage(r.Context(), rpc.PluginStoragePurgeReq{
			Scope:       "plugin",
			WorkspaceID: ra.wsID,
			PluginID:    pluginID,
		})
	}
	_, _ = s.callSandboxRevokeDigest(r.Context(), pluginID, "", "plugin_uninstalled")

	// Step 4: CP-13 single-path deletion for D-64 install & D-65 consents.
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "plugin_install",
		Table:       "app.plugin_install",
		RecordID:    pluginID,
	}); err != nil {
		writeError(w, http.StatusBadRequest, "uninstall_failed", err.Error())
		return
	}
	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(r.Context(), pluginID)
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "plugin_removed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"plugin:" + pluginID},
		Result:         "ok",
	})
	s.persistState()

	removed := []string{"설치 기록(D-64)", "에이전트 권한 동의(D-65)", "에이전트 조립 블록 및 새 리비전 반영"}
	if !req.KeepStorage {
		removed = append(removed, "플러그인 전용 격리 저장소(D-71)")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"uninstalled":         true,
		"affected_agents":     affectedAgents,
		"deleted_storage":     !req.KeepStorage,
		"removed":             removed,
		"cannot_delete":       cannotDelete,
		"cannot_delete_items": cannotDelete,
		"pending_cleanup":     pendingCleanup,
	})
}

// --- F-660 Versioning & Updates ---

func (s *Server) handleListUpdates(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	installs := s.marketSvc.InstalledPlugins(ra.wsID)
	plans := make([]*marketplace.UpdatePlan, 0)
	for _, inst := range installs {
		versions := s.marketSvc.ListPluginVersions(inst.MarketName, inst.PluginID)
		for _, v := range versions {
			if v.Status == manifest.StatusPublished && manifest.CompareSemVer(v.Manifest.Version, inst.Version) > 0 {
				if plan, err := s.marketSvc.EvaluateUpdate(r.Context(), ra.wsID, inst.MarketName, inst.PluginID, inst.Version, v.Manifest.Version); err == nil && plan != nil {
					plans = append(plans, plan)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": plans})
}

func (s *Server) handleUpdatePlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		PluginID                string   `json:"plugin_id"`
		MarketName              string   `json:"market_name,omitempty"`
		TargetVersion           string   `json:"target_version"`
		AgentIDs                []string `json:"agent_ids,omitempty"`
		Defer                   bool     `json:"defer,omitempty"`
		PermissionSummaryDigest string   `json:"permission_summary_digest,omitempty"`
		ReauthToken             string   `json:"reauth_token,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	mkt := strings.TrimSpace(req.MarketName)
	if mkt == "" {
		mkt = marketplace.OfficialMarketName
	}
	if req.Defer {
		s.marketSvc.DeferUpdate(ra.wsID, mkt, req.PluginID, req.TargetVersion)
		s.persistState()
		writeJSON(w, http.StatusOK, map[string]any{"deferred": true, "target_version": req.TargetVersion})
		return
	}

	// Evaluate update plan first to check permission expansion -> F-805 re-auth (OD-14).
	curVer := ""
	for _, inst := range s.marketSvc.InstalledPlugins(ra.wsID) {
		if inst.PluginID == req.PluginID && (inst.MarketName == mkt || mkt == "") {
			curVer = inst.Version
			mkt = inst.MarketName
			break
		}
	}
	if curVer == "" {
		writeError(w, http.StatusNotFound, "not_installed", "설치된 플러그인을 찾을 수 없어요.")
		return
	}
	plan, err := s.marketSvc.EvaluateUpdate(r.Context(), ra.wsID, mkt, req.PluginID, curVer, req.TargetVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "update_eval_failed", err.Error())
		return
	}
	if plan.PermissionExpanded {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "plugin_update_reconsent",
			TargetID:    req.PluginID + "@" + req.TargetVersion,
			WorkspaceID: ra.wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "권한이 넓어진 새 버전으로 업데이트하려면 본인 재확인이 필요해요.")
			return
		}
	}

	inst, appliedPlan, err := s.marketSvc.ApplyPluginUpdate(r.Context(), ra.wsID, mkt, req.PluginID, req.TargetVersion, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "update_failed", err.Error())
		return
	}

	// Update pinned blocks on selected (or all affected) agents & mint new immutable AgentRevisions (F-660 MUST 4).
	targetAgents := make(map[string]bool, len(req.AgentIDs))
	for _, id := range req.AgentIDs {
		targetAgents[id] = true
	}
	var updatedAgents []string
	nowStr := s.clock().UTC().Format(time.RFC3339)
	s.mu.Lock()
	for _, ag := range s.agents {
		if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
			continue
		}
		if len(targetAgents) > 0 && !targetAgents[ag.ID] {
			continue
		}
		changed := false
		for i := range ag.Blocks {
			if ag.Blocks[i].PluginID == req.PluginID {
				ag.Blocks[i].PluginVersion = inst.Version
				ag.Blocks[i].PluginDigest = inst.DigestSHA256
				ag.Blocks[i].MarketName = inst.MarketName
				changed = true
			}
		}
		if changed {
			nextNum := nextRevisionNumber(ag.Revisions)
			revID := newCoreID("rev")
			brainHash := ""
			if curRev, ok := findRevision(ag.Revisions, ag.LiveRevisionID); ok {
				brainHash = curRev.BrainHash
			}
			for i := range ag.Revisions {
				if ag.Revisions[i].Label == "live" {
					ag.Revisions[i].Label = "archived"
				}
			}
			ag.Revisions = append([]AgentRevision{{
				ID:             revID,
				RevisionNumber: nextNum,
				Label:          "live",
				Labels:         []string{"live", "latest"},
				BrainVersion:   ag.LiveBrainVersion,
				BrainHash:      brainHash,
				Blocks:         append([]RuntimeBlock(nil), ag.Blocks...),
				ContentHash:    ComputeRevisionHash(nextNum, brainHash, ag.Blocks),
				CreatedAt:      nowStr,
				Summary:        "플러그인 업데이트 반영: " + inst.PluginID + "@" + inst.Version,
			}}, ag.Revisions...)
			ag.LiveRevisionID = revID
			ag.LiveRevisionNumber = nextNum
			ag.LatestRevisionID = revID
			ag.UpdatedAt = nowStr
			updatedAgents = append(updatedAgents, ag.ID)
		}
	}
	s.mu.Unlock()

	for _, agID := range updatedAgents {
		_, _, _ = s.marketSvc.GrantOrUpdateConsent(marketplace.ConsentInput{
			WorkspaceID:             ra.wsID,
			AgentID:                 agID,
			PluginID:                inst.PluginID,
			MarketName:              inst.MarketName,
			Version:                 inst.Version,
			ConsentedBy:             ra.principal.AccountID,
			PermissionSummaryDigest: req.PermissionSummaryDigest,
		})
	}
	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(r.Context(), req.PluginID)
	}
	if appliedPlan.PermissionExpanded {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "plugin_permission_expanded",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"plugin:" + req.PluginID + "@" + inst.Version},
			Result:         "ok",
		})
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"updated":         true,
		"install":         inst,
		"plan":            appliedPlan,
		"affected_agents": updatedAgents,
	})
}

func (s *Server) handleSetAutoUpdate(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		MarketName string `json:"market_name,omitempty"`
		PluginID   string `json:"plugin_id"`
		Enabled    bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	s.marketSvc.SetAutoUpdate(ra.wsID, req.MarketName, req.PluginID, req.Enabled)
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"auto_update": req.Enabled})
}

// --- F-663 Custom Markets, Sync, Key Rotation & Official Market/Recall Settings ---

func (s *Server) handleAddCustomMarketV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "market:custom:add")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 지정 마켓을 추가할 수 있어요.")
		return
	}
	var req struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		PublicKey   string `json:"public_key_hex"`
		Fingerprint string `json:"fingerprint_hex"`
		FetchRemote bool   `json:"fetch_remote"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "custom_market_add",
		TargetID:    req.Name,
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "사용자 지정 마켓 공개키를 등록하려면 본인 재확인이 필요해요.")
		return
	}
	mkt, err := s.marketSvc.AddCustomMarketWithOptions(r.Context(), marketplace.AddCustomMarketInput{
		Name:                   req.Name,
		URL:                    req.URL,
		PublicKeyHex:           req.PublicKey,
		ExpectedFingerprintHex: req.Fingerprint,
		AddedBy:                ra.principal.AccountID,
		FetchRemote:            req.FetchRemote,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, marketplace.ErrIsolationRequired) {
			status = http.StatusForbidden
		}
		writeError(w, status, "custom_market_invalid", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "custom_market_added",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"market:" + mkt.Name},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusCreated, CustomMarketDTO{
		ID:             mkt.ID,
		Name:           mkt.Name,
		URL:            mkt.URL,
		PublicKeyHex:   mkt.PublicKeyHex,
		FingerprintHex: mkt.FingerprintHex,
		LastEdition:    mkt.LastEdition,
		Verified:       mkt.Verified,
		CreatedAt:      mkt.CreatedAt.Format(time.RFC3339),
	})
}

func (s *Server) handleRemoveCustomMarketV2(w http.ResponseWriter, r *http.Request, ra reqAuth, nameOrID string) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "market:custom:remove")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 지정 마켓을 제거할 수 있어요.")
		return
	}
	tok := extractReauthToken(r, "")
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "custom_market_remove",
		TargetID:    nameOrID,
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "사용자 지정 마켓을 제거하려면 본인 재확인이 필요해요.")
		return
	}
	affectedIDs, err := s.marketSvc.RemoveCustomMarketWithAffected(nameOrID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	// F-663 TC-663-13: Immediately enforce OD-60 suspension across engine/sandboxd/egress/agents!
	for _, pid := range affectedIDs {
		_ = s.RevokePluginAndEnforce(r.Context(), manifest.RevocationEntry{
			ID:             pid,
			Status:         manifest.StatusSuspended,
			ReasonCategory: manifest.ReasonAuthorRequest,
			RevokedAt:      s.clock().UTC(),
		})
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "custom_market_removed",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"market:" + nameOrID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"removed": true, "suspended_plugins": affectedIDs})
}

func (s *Server) handleSyncCustomMarket(w http.ResponseWriter, r *http.Request, ra reqAuth, marketName string) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "market:custom:sync")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 마켓 목록을 동기화할 수 있어요.")
		return
	}
	res, err := s.marketSvc.SyncCustomMarket(r.Context(), marketName)
	if err != nil {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			EventKind:   "market_catalog_verification_failed",
			Title:       "마켓 목록 검증에 실패했어요",
			Body:        fmt.Sprintf("마켓 %q의 서명·판 번호·만료 검증에 실패해 목록을 반영하지 않았어요.", marketName),
		})
		writeError(w, http.StatusBadGateway, "catalog_sync_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"synced":        true,
		"edition":       res.Edition,
		"plugins_count": res.EntriesProcessed,
		"result":        res,
	})
}

func (s *Server) handleConfirmMarketKey(w http.ResponseWriter, r *http.Request, ra reqAuth, marketName string) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "market:custom:confirm_key")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 마켓 서명 키 교체를 승인할 수 있어요.")
		return
	}
	var req struct {
		NewPublicKeyHex   string `json:"new_public_key_hex"`
		NewFingerprintHex string `json:"new_fingerprint_hex"`
		OldKeySignature   string `json:"old_key_signature"`
		ReauthToken       string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "market_key_confirm",
		TargetID:    marketName,
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "마켓 키 교체를 승인하려면 본인 재확인이 필요해요.")
		return
	}
	if err := s.marketSvc.ConfirmMarketKeyRotation(marketName, req.NewPublicKeyHex, req.NewFingerprintHex, req.OldKeySignature); err != nil {
		writeError(w, http.StatusBadRequest, "key_confirm_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "market_key_change_confirmed",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"market:" + marketName},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true})
}

func (s *Server) handleGetMarketSettings(w http.ResponseWriter, _ *http.Request, _ reqAuth) {
	writeJSON(w, http.StatusOK, s.marketSvc.GetMarketSettings())
}

func (s *Server) handleUpdateMarketSettings(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "market:settings")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 마켓 연결 설정을 바꿀 수 있어요.")
		return
	}
	var req struct {
		OfficialMarketEnabled *bool  `json:"official_market_enabled,omitempty"`
		OfficialMirrorURL     string `json:"official_mirror_url,omitempty"`
		OfficialRecallEnabled *bool  `json:"official_recall_enabled,omitempty"`
		ReauthToken           string `json:"reauth_token,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	cur := s.marketSvc.GetMarketSettings()
	if req.OfficialMarketEnabled != nil || req.OfficialMirrorURL != "" {
		enabled := cur.OfficialMarketEnabled
		if req.OfficialMarketEnabled != nil {
			enabled = *req.OfficialMarketEnabled
		}
		mirror := cur.OfficialMirrorURL
		if req.OfficialMirrorURL != "" {
			mirror = req.OfficialMirrorURL
		}
		updated, err := s.marketSvc.UpdateMarketSettings(enabled, mirror)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_market_settings", err.Error())
			return
		}
		cur = updated
	}
	if req.OfficialRecallEnabled != nil && *req.OfficialRecallEnabled != cur.OfficialRecallEnabled {
		if !*req.OfficialRecallEnabled {
			// OD-142/OD-145/AC-824-15: Disabling official recall list REQUIRES F-805 re-auth!
			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:        "recall_list_disable",
				WorkspaceID: ra.wsID,
			}); err != nil {
				writeError(w, http.StatusForbidden, "reauth_required", "공식 회수 목록 받기를 끄려면 본인 재확인이 필요해요.")
				return
			}
			cur = s.marketSvc.SetOfficialRecallEnabled(false, ra.principal.AccountID)
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "recall_list_disabled",
				ChainScope:     audit.ScopePlatform,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				Result:         "ok",
			})
		} else {
			cur = s.marketSvc.SetOfficialRecallEnabled(true, ra.principal.AccountID)
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "recall_list_enabled",
				ChainScope:     audit.ScopePlatform,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				Result:         "ok",
			})
		}
	}
	s.persistState()
	writeJSON(w, http.StatusOK, cur)
}

// --- F-615 Plugin Secret Bindings ---

func (s *Server) handleBindPluginSecret(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		AgentID      string   `json:"agent_id"`
		PluginID     string   `json:"plugin_id"`
		ItemID       string   `json:"item_id"`
		ConnectionID string   `json:"connection_id,omitempty"`
		SecretRef    string   `json:"secret_ref,omitempty"`
		AllowedHosts []string `json:"allowed_hosts,omitempty"`
		Placement    string   `json:"placement,omitempty"`
		HeaderName   string   `json:"header_name,omitempty"`
		QueryParam   string   `json:"query_param,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, req.AgentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	secretRef := strings.TrimSpace(req.SecretRef)
	hosts := req.AllowedHosts
	if req.ConnectionID != "" {
		s.mu.RLock()
		conn := s.connections[req.ConnectionID]
		s.mu.RUnlock()
		if conn == nil || conn.WorkspaceID != ra.wsID || conn.Status != "connected" {
			writeError(w, http.StatusBadRequest, "invalid_connection", "활성 상태인 외부 연결만 플러그인에 묶을 수 있어요.")
			return
		}
		if secretRef == "" {
			secretRef = conn.SecretID
		}
		if len(hosts) == 0 && conn.Host != "" {
			hosts = []string{conn.Host}
		}
	}
	b := marketplace.SecretBinding{
		WorkspaceID:  ra.wsID,
		AgentID:      req.AgentID,
		PluginID:     req.PluginID,
		ItemID:       req.ItemID,
		ConnectionID: req.ConnectionID,
		SecretRef:    secretRef,
		AllowedHosts: hosts,
		Placement:    req.Placement,
		HeaderName:   req.HeaderName,
		QueryParam:   req.QueryParam,
	}
	if err := s.marketSvc.BindPluginSecret(b); err != nil {
		writeError(w, http.StatusBadRequest, "secret_binding_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusCreated, map[string]any{"bound": true, "item_id": b.ItemID, "plugin_id": b.PluginID})
}

// --- F-670 / F-671 Ratings Eligibility, Submit (GP-9 PII Masking, Zero account_id Leak) & Delete ---

func (s *Server) handleRatingEligibility(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	pluginID := strings.TrimSpace(r.URL.Query().Get("plugin_id"))
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "plugin_id_required", "plugin_id가 필요해요.")
		return
	}
	if s.usageMeter.IsUnavailable() {
		writeError(w, http.StatusServiceUnavailable, "usage_unavailable", "지금 평가할 수 없어요.")
		return
	}
	rec, _ := s.usageMeter.GetPluginUsage(ra.wsID, ra.principal.AccountID, pluginID)
	elig := s.marketSvc.CheckRatingEligibility(ra.wsID, ra.principal.AccountID, pluginID, rec.RunCount, rec.FirstUsedAt)
	isInst := len(s.marketSvc.InstalledAgentIDs(ra.wsID, pluginID)) > 0
	if !isInst {
		for _, inst := range s.marketSvc.InstalledPlugins(ra.wsID) {
			if inst.PluginID == pluginID {
				isInst = true
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"eligible":        elig.Eligible,
		"reason":          elig.Reason,
		"installed":       isInst,
		"has_executed":    rec.RunCount > 0,
		"min_usage_met":   elig.Eligible,
		"runs_completed":  rec.RunCount,
		"runs_required":   3,
		"runs_remaining":  elig.RunsRemaining,
		"hours_remaining": elig.HoursRemaining,
	})
}

func (s *Server) handleRatePluginV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if s.usageMeter.IsUnavailable() {
		writeError(w, http.StatusServiceUnavailable, "usage_unavailable", "지금 평가할 수 없어요.")
		return
	}
	var req struct {
		PluginID string `json:"plugin_id"`
		Version  string `json:"version,omitempty"`
		Score    int    `json:"score"`
		Review   string `json:"review"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	reviewText := strings.TrimSpace(req.Review)
	maskedNotice := false
	// F-670 MUST 5: Inspect review via isolated guard GP-9 with ProvenanceExternal (fail-closed; mask PII!).
	if reviewText != "" && s.guardClient != nil {
		gResp, gErr := s.callGuardCheck(r.Context(), rpc.GuardCheckReq{
			GP:          rpc.GP9,
			WorkspaceID: ra.wsID,
			Provenance:  manifest.ProvenanceExternal,
			Content:     reviewText,
		})
		if gErr != nil || gResp == nil {
			writeError(w, http.StatusServiceUnavailable, "guard_unavailable", "보안 가드 검사에 실패해 평가를 보류했어요.")
			return
		}
		if gResp.Verdict == rpc.VerdictBlock || gResp.InjectionTaint {
			writeError(w, http.StatusForbidden, "guard_blocked", "보안 정책상 허용되지 않는 내용(시크릿·숨은 지시 등)이 포함되어 평가를 등록할 수 없어요.")
			return
		}
		if gResp.Verdict == rpc.VerdictMask && gResp.SanitizedText != "" {
			reviewText = gResp.SanitizedText
			maskedNotice = true
		}
	}

	rec, _ := s.usageMeter.GetPluginUsage(ra.wsID, ra.principal.AccountID, req.PluginID)
	pubRev, err := s.marketSvc.RatePluginWithEligibility(r.Context(), marketplace.RatePluginInput{
		WorkspaceID: ra.wsID,
		AccountID:   ra.principal.AccountID,
		AuthorName:  ra.principal.DisplayName,
		PluginID:    req.PluginID,
		Version:     req.Version,
		Score:       req.Score,
		Review:      reviewText,
		Runs:        rec.RunCount,
		FirstUsedAt: rec.FirstUsedAt,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, marketplace.ErrRatingIneligible) {
			status = http.StatusForbidden
		}
		writeError(w, status, "rating_failed", err.Error())
		return
	}
	s.persistState()
	// F-670 MUST 6: PublicReviewDTO contains ZERO account_id or workspace_id!
	writeJSON(w, http.StatusOK, map[string]any{
		"review":        pubRev,
		"masked_notice": maskedNotice,
	})
}

func (s *Server) handleDeleteRating(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	pluginID := strings.TrimSpace(r.URL.Query().Get("plugin_id"))
	version := strings.TrimSpace(r.URL.Query().Get("version"))
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "plugin_id_required", "plugin_id가 필요해요.")
		return
	}
	if !s.marketSvc.DeleteRating(ra.principal.AccountID, pluginID, version) {
		writeError(w, http.StatusNotFound, "not_found", "삭제할 내 평가를 찾을 수 없어요.")
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- Rich F-640 / F-627 / F-671 MarketPluginDTO Mapper ---

func (s *Server) mapToMarketDTORich(
	wsID string,
	p *marketplace.CatalogPlugin,
	installed bool,
	inst *marketplace.PluginInstall,
	agentIDs []string,
	officialCollisions map[string]string,
) MarketPluginDTO {
	base := mapToMarketDTO(p, installed, agentIDs)

	// Populate F-640/F-627/F-651/F-660/F-671 fields cleanly.
	mktSlug := p.MarketName
	if mktSlug == "" {
		mktSlug = marketplace.OfficialMarketName
	}
	base.QualifiedID = p.Manifest.ID + "@" + mktSlug
	base.CanonicalID = base.QualifiedID
	base.Summary = p.Manifest.Summary
	base.License = p.Manifest.License
	base.Runtime = string(p.Manifest.Runtime)
	base.RequiresIsolation = p.Manifest.Runtime == manifest.RuntimeContainer
	base.HasNetwork = len(p.Manifest.Permissions.NetworkDestinations) > 0 || len(p.Manifest.Permissions.NetworkRules) > 0
	for _, blk := range p.Manifest.Blocks {
		if blk.ActionKind == manifest.ActionKindMoneyOut {
			base.HasPayment = true
			break
		}
	}
	base.Changelog = p.Manifest.Changelog
	base.DataHandling = p.Manifest.DataHandling
	base.PrivacyPolicyURL = p.Manifest.PrivacyPolicyURL
	base.ExternalOperator = p.Manifest.Operator
	if p.Manifest.Operator != nil && p.Manifest.Operator.Name != "" {
		base.HasExternalOperator = true
		base.ExternalOperatorName = p.Manifest.Operator.Name
	}
	base.Connections = p.Manifest.Connections
	base.Dependencies = p.Manifest.Dependencies
	base.UnofficialServiceNotice = marketplace.IsUnofficialServiceIntegration(p.Manifest)
	if !p.PublishedAt.IsZero() {
		base.PublishedAt = p.PublishedAt.UTC().Format(time.RFC3339)
	}
	if !p.VerificationReport.VerifiedAt.IsZero() {
		base.VerifiedAt = p.VerificationReport.VerifiedAt.UTC().Format(time.RFC3339)
	}

	// Platform-authored risk-ordered Permission Summary (F-604).
	if p.PermissionSummary != nil {
		base.PermissionSummary = p.PermissionSummary.Items
		base.PermissionSummaryDigest = p.PermissionSummary.DigestSHA256
	} else if ps, err := manifest.BuildPermissionSummary(&p.Manifest, nil); err == nil && ps != nil {
		base.PermissionSummary = ps.Items
		base.PermissionSummaryDigest = ps.DigestSHA256
	}
	if len(base.PermissionSummary) > 0 {
		richPerms := make([]MarketPluginPermDTO, 0, len(base.PermissionSummary))
		for _, item := range base.PermissionSummary {
			rl := "low"
			switch {
			case item.RiskRank <= 2:
				rl = "critical"
			case item.RiskRank <= 4:
				rl = "high"
			case item.RiskRank <= 6:
				rl = "medium"
			}
			richPerms = append(richPerms, MarketPluginPermDTO{
				ID:          item.ID,
				Name:        item.Title,
				Description: item.PlatformText,
				Reason:      item.PublisherReason,
				Required:    item.Required,
				RiskLevel:   rl,
				Category:    item.Category,
			})
		}
		base.Permissions = richPerms
	}

	// F-627 8-section Verification Report summary (NEVER forbidden "안전 검사" copy!).
	rep := p.VerificationReport
	unchecked := rep.UncheckedItems
	if unchecked == nil {
		unchecked = []string{}
	}
	base.VerificationReport = &MarketVerificationReportDTO{
		Status:            rep.Status,
		Passed:            rep.Passed,
		Summary:           rep.Summary,
		VerifiedAt:        rep.VerifiedAt.UTC().Format(time.RFC3339),
		LastRescannedAt:   rep.LastRescannedAt,
		ReportDigest:      rep.ReportDigest,
		RuleBundleVersion: rep.RuleBundleVersion,
		HumanReview:       rep.HumanReview,
		UncheckedItems:    unchecked,
		NotChecked:        unchecked,
		Stages:            rep.Stages,
		Checks:            rep.Checks,
		Provenance:        rep.ProvenanceInfo,
	}

	// F-670 / F-671 Deduplicated Rating Summary + ZERO account_id PublicReviews!
	rs := marketplace.ComputeRatingSummary(p)
	base.RatingAverage = rs.Average
	base.RatingCount = rs.AccountCount
	base.LowSampleBadge = rs.LowSample
	base.RatingDistribution = rs.Distribution
	base.CurrentVersionRatingAverage = rs.CurrentVersionAverage
	base.CurrentVersionRatingCount = rs.CurrentVersionCount
	base.MajorChangeNotice = rs.MajorChangeNotice
	base.MajorChangeInVersion = rs.MajorChangeNotice
	base.Reviews = s.marketSvc.ListPublicReviews(p.Manifest.ID)

	// Per-agent active consents map (F-651).
	consents := s.marketSvc.ListConsents(wsID, "", p.Manifest.ID)
	if len(consents) > 0 {
		cm := make(map[string]MarketConsentDTO, len(consents))
		for _, c := range consents {
			cm[c.AgentID] = MarketConsentDTO{
				GrantedOptionalPerms:    c.GrantedOptionalPerms,
				GrantedConnectionScopes: c.GrantedConnectionScopes,
				Status:                  c.Status,
				Version:                 c.Version,
				ConsentedAt:             c.ConsentedAt.UTC().Format(time.RFC3339),
			}
		}
		base.Consents = cm
	}

	// Version history & available update (F-660).
	vers := s.marketSvc.ListPluginVersions(mktSlug, p.Manifest.ID)
	if len(vers) > 0 {
		vDTOs := make([]MarketVersionDTO, 0, len(vers))
		for _, v := range vers {
			vDTO := MarketVersionDTO{
				Version:            v.Manifest.Version,
				Status:             string(v.Status),
				Changelog:          v.Manifest.Changelog,
				Summary:            v.Manifest.Changelog,
				PermissionExpanded: v.MajorChangeFromPrev,
				MajorChange:        v.MajorChangeFromPrev,
			}
			if !v.PublishedAt.IsZero() {
				vDTO.PublishedAt = v.PublishedAt.UTC().Format(time.RFC3339)
			}
			vDTOs = append(vDTOs, vDTO)
			if inst != nil && v.Status == manifest.StatusPublished && manifest.CompareSemVer(v.Manifest.Version, inst.Version) > 0 {
				expanded, reasons := marketplace.ComparePermissions(p.Manifest, v.Manifest)
				pubAt := ""
				if !v.PublishedAt.IsZero() {
					pubAt = v.PublishedAt.UTC().Format(time.RFC3339)
				}
				psDigest := ""
				if v.PermissionSummary != nil {
					psDigest = v.PermissionSummary.DigestSHA256
				}
				base.AvailableUpdate = &MarketAvailableUpdateDTO{
					TargetVersion:           v.Manifest.Version,
					PublishedAt:             pubAt,
					EligibleAutoUpdate:      !expanded && manifest.IsPatchUpgradeOnly(inst.Version, v.Manifest.Version),
					PermissionExpanded:      expanded,
					ExpandsPermissions:      expanded,
					PermissionDiffs:         reasons,
					TextChanged:             p.VerificationReport.VerifiedTextDigest != v.VerificationReport.VerifiedTextDigest,
					Changelog:               v.Manifest.Changelog,
					PublisherChangelog:      v.Manifest.Changelog,
					PermissionSummaryDigest: psDigest,
				}
			}
		}
		base.Versions = vDTOs
	}

	// OD-153 collision notices.
	if warn, ok := officialCollisions[p.Manifest.ID]; ok {
		base.SimilarOfficialWarning = warn
	}
	if !installed {
		var otherIDs, otherNames []string
		for _, oi := range s.marketSvc.InstalledPlugins(wsID) {
			if oi.MarketName != mktSlug {
				otherIDs = append(otherIDs, oi.PluginID)
				if op, ok := s.marketSvc.GetPluginVersion(oi.MarketName, oi.PluginID, oi.Version); ok && op != nil {
					otherNames = append(otherNames, op.Manifest.Name)
				}
			}
		}
		if finds := marketplace.CheckTyposquat(p.Manifest.ID, p.Manifest.Name, otherIDs, otherNames); len(finds) > 0 {
			base.SimilarInstalledConflict = finds[0].Message
		}
	}

	return base
}
