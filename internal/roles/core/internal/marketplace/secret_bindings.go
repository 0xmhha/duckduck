// SPDX-License-Identifier: AGPL-3.0-only

package marketplace

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// SecretBindingStatusActive indicates an active secret binding eligible for Egress injection (F-615).
	SecretBindingStatusActive = "active"
	// SecretBindingStatusDisconnecting stops secret release immediately while keys revocation completes (TC-615-2).
	SecretBindingStatusDisconnecting = "disconnecting"
)

var (
	// ErrInvalidSecretBinding is returned when a secret binding violates F-615 structure or placement rules.
	ErrInvalidSecretBinding = errors.New("marketplace: invalid secret binding")
	// ErrUnverifiedPluginSecret is returned when a dev-mode or unverified plugin attempts to bind secrets (OD-63).
	ErrUnverifiedPluginSecret = errors.New("marketplace: dev-mode or unverified plugin cannot bind secrets (OD-63)")
)

// SecretBinding maps a strict 4-tuple (WorkspaceID, AgentID, PluginID, ItemID) to an opaque secret reference
// (never the plaintext secret value) injected only by the Egress proxy for declared AllowedHosts (F-615, SR-35, SR-53).
type SecretBinding struct {
	WorkspaceID  string    `json:"workspace_id"`
	AgentID      string    `json:"agent_id"`
	PluginID     string    `json:"plugin_id"`
	ItemID       string    `json:"item_id"`
	ConnectionID string    `json:"connection_id,omitempty"`
	SecretRef    string    `json:"secret_ref"`
	AllowedHosts []string  `json:"allowed_hosts"`
	Placement    string    `json:"placement"` // "header" | "query" | "body"
	HeaderName   string    `json:"header_name,omitempty"`
	QueryParam   string    `json:"query_param,omitempty"`
	Status       string    `json:"status"` // "active" | "disconnecting"
	DevMode      bool      `json:"dev_mode,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func secretBindingKey(wsID, agentID, pluginID, itemID string) string {
	return wsID + "\x00" + agentID + "\x00" + pluginID + "\x00" + itemID
}

// BindPluginSecret creates or updates a 4-tuple secret binding after verifying placement,
// host subset, and verified non-dev-mode plugin status (F-615, OD-63).
func (s *Service) BindPluginSecret(b SecretBinding) error {
	b.WorkspaceID = strings.TrimSpace(b.WorkspaceID)
	b.AgentID = strings.TrimSpace(b.AgentID)
	b.PluginID = strings.TrimSpace(b.PluginID)
	b.ItemID = strings.TrimSpace(b.ItemID)
	b.ConnectionID = strings.TrimSpace(b.ConnectionID)
	b.SecretRef = strings.TrimSpace(b.SecretRef)
	b.Placement = strings.ToLower(strings.TrimSpace(b.Placement))
	b.HeaderName = strings.TrimSpace(b.HeaderName)
	b.QueryParam = strings.TrimSpace(b.QueryParam)

	if b.WorkspaceID == "" || b.AgentID == "" || b.PluginID == "" || b.ItemID == "" {
		return fmt.Errorf("%w: workspace_id, agent_id, plugin_id, and item_id are all required", ErrInvalidSecretBinding)
	}
	if b.SecretRef == "" {
		return fmt.Errorf("%w: secret_ref is required", ErrInvalidSecretBinding)
	}
	if b.Placement != "header" && b.Placement != "query" && b.Placement != "body" {
		return fmt.Errorf("%w: placement %q must be one of header, query, body", ErrInvalidSecretBinding, b.Placement)
	}
	if b.Placement == "header" && b.HeaderName == "" {
		return fmt.Errorf("%w: header placement requires header_name", ErrInvalidSecretBinding)
	}
	if b.Placement == "query" && b.QueryParam == "" {
		return fmt.Errorf("%w: query placement requires query_param", ErrInvalidSecretBinding)
	}
	if len(b.AllowedHosts) == 0 {
		return fmt.Errorf("%w: allowed_hosts must not be empty", ErrInvalidSecretBinding)
	}
	if b.DevMode {
		return ErrUnverifiedPluginSecret
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.findPluginLocked("", b.PluginID, "")
	if p == nil || !p.VerificationReport.Passed {
		return ErrUnverifiedPluginSecret
	}
	if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
		return fmt.Errorf("%w: plugin %s is %s", ErrPluginRevoked, b.PluginID, p.Status)
	}

	declaredHosts := collectDeclaredHosts(p.Manifest)
	normHosts := make([]string, 0, len(b.AllowedHosts))
	for _, h := range b.AllowedHosts {
		nh := normalizeHostSimple(h)
		if nh == "" || strings.Contains(nh, "*") {
			return fmt.Errorf("%w: invalid allowed host %q", ErrInvalidSecretBinding, h)
		}
		if !declaredHosts[nh] {
			return fmt.Errorf("%w: host %q is not declared in plugin permissions.network_destinations", ErrInvalidSecretBinding, h)
		}
		normHosts = append(normHosts, nh)
	}
	sort.Strings(normHosts)

	now := s.clock().UTC()
	if s.secretBindings == nil {
		s.secretBindings = make(map[string]*SecretBinding)
	}
	key := secretBindingKey(b.WorkspaceID, b.AgentID, b.PluginID, b.ItemID)
	created := now
	if existing, ok := s.secretBindings[key]; ok && !existing.CreatedAt.IsZero() {
		created = existing.CreatedAt
	}
	b.AllowedHosts = normHosts
	b.Status = SecretBindingStatusActive
	b.CreatedAt = created
	b.UpdatedAt = now
	s.secretBindings[key] = cloneSecretBinding(&b)
	return nil
}

// LookupPluginSecretBindings returns ONLY active bindings matching the exact (wsID, agentID, pluginID) tuple.
// Plugin A can never see Plugin B's bindings, and "disconnecting" bindings are immediately excluded (F-615, TC-615-1/2).
func (s *Service) LookupPluginSecretBindings(wsID, agentID, pluginID string) []SecretBinding {
	if wsID == "" || agentID == "" || pluginID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []SecretBinding
	for _, b := range s.secretBindings {
		if b == nil || b.Status != SecretBindingStatusActive {
			continue
		}
		if b.WorkspaceID == wsID && b.AgentID == agentID && b.PluginID == pluginID {
			out = append(out, *cloneSecretBinding(b))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ItemID < out[j].ItemID })
	return out
}

// LookupPluginSecretBinding returns a single active secret binding matching the exact 4-tuple (TC-615-1).
func (s *Service) LookupPluginSecretBinding(wsID, agentID, pluginID, itemID string) (*SecretBinding, bool) {
	if wsID == "" || agentID == "" || pluginID == "" || itemID == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.secretBindings[secretBindingKey(wsID, agentID, pluginID, itemID)]
	if !ok || b == nil || b.Status != SecretBindingStatusActive {
		return nil, false
	}
	return cloneSecretBinding(b), true
}

// ListWorkspaceSecretBindings returns all secret bindings (both active and disconnecting) in wsID.
func (s *Service) ListWorkspaceSecretBindings(wsID string) []SecretBinding {
	if wsID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []SecretBinding
	for _, b := range s.secretBindings {
		if b != nil && b.WorkspaceID == wsID {
			out = append(out, *cloneSecretBinding(b))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentID != out[j].AgentID {
			return out[i].AgentID < out[j].AgentID
		}
		if out[i].PluginID != out[j].PluginID {
			return out[i].PluginID < out[j].PluginID
		}
		return out[i].ItemID < out[j].ItemID
	})
	return out
}

// BeginDisconnectSecretBindings immediately transitions matching bindings in wsID to "disconnecting"
// so secret release stops immediately even if upstream keys.DeleteSecret fails (F-615, TC-615-2).
func (s *Service) BeginDisconnectSecretBindings(wsID, pluginID, connectionID string) []SecretBinding {
	if wsID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock().UTC()
	var affected []SecretBinding
	for _, b := range s.secretBindings {
		if b == nil || b.WorkspaceID != wsID {
			continue
		}
		if pluginID != "" && b.PluginID != pluginID {
			continue
		}
		if connectionID != "" && b.ConnectionID != connectionID {
			continue
		}
		b.Status = SecretBindingStatusDisconnecting
		b.UpdatedAt = now
		affected = append(affected, *cloneSecretBinding(b))
	}
	sort.Slice(affected, func(i, j int) bool {
		if affected[i].PluginID != affected[j].PluginID {
			return affected[i].PluginID < affected[j].PluginID
		}
		return affected[i].ItemID < affected[j].ItemID
	})
	return affected
}

// CompleteDisconnectSecretBindings removes matching "disconnecting" bindings after keys.DeleteSecret succeeds.
func (s *Service) CompleteDisconnectSecretBindings(wsID, pluginID, connectionID string) int {
	if wsID == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	removed := 0
	for k, b := range s.secretBindings {
		if b == nil || b.WorkspaceID != wsID || b.Status != SecretBindingStatusDisconnecting {
			continue
		}
		if pluginID != "" && b.PluginID != pluginID {
			continue
		}
		if connectionID != "" && b.ConnectionID != connectionID {
			continue
		}
		delete(s.secretBindings, k)
		removed++
	}
	return removed
}

// DeleteAgentSecretBindings removes all secret bindings belonging to (wsID, agentID).
func (s *Service) DeleteAgentSecretBindings(wsID, agentID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteAgentSecretBindingsLocked(wsID, agentID)
}

func (s *Service) deleteAgentSecretBindingsLocked(wsID, agentID string) int {
	removed := 0
	for k, b := range s.secretBindings {
		if b != nil && b.WorkspaceID == wsID && b.AgentID == agentID {
			delete(s.secretBindings, k)
			removed++
		}
	}
	return removed
}

// DeleteWorkspaceSecretBindings removes all secret bindings belonging to wsID.
func (s *Service) DeleteWorkspaceSecretBindings(wsID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteWorkspaceSecretBindingsLocked(wsID)
}

func (s *Service) deleteWorkspaceSecretBindingsLocked(wsID string) int {
	removed := 0
	for k, b := range s.secretBindings {
		if b != nil && b.WorkspaceID == wsID {
			delete(s.secretBindings, k)
			removed++
		}
	}
	return removed
}

func cloneSecretBinding(b *SecretBinding) *SecretBinding {
	if b == nil {
		return nil
	}
	cp := *b
	cp.AllowedHosts = append([]string(nil), b.AllowedHosts...)
	return &cp
}
