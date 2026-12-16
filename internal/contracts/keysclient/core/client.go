// SPDX-License-Identifier: AGPL-3.0-only
// Package core provides the compile-time scoped keys client for the core role (OD-167).
package core

import (
	"context"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
)

type Client struct {
	uds *serviceauth.UDSClient
}

func New(uds *serviceauth.UDSClient) *Client { return &Client{uds: uds} }

func (c *Client) WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error) {
	var resp rpc.WrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", req, &resp)
}

func (c *Client) UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error) {
	var resp rpc.UnwrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", req, &resp)
}

func (c *Client) BatchUnwrapDEK(ctx context.Context, req rpc.BatchUnwrapDEKReq) (*rpc.BatchUnwrapDEKResp, error) {
	var resp rpc.BatchUnwrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/batch-unwrap", "dek.batch_unwrap", req, &resp)
}

func (c *Client) ComputeHMAC(ctx context.Context, req rpc.ComputeHMACReq) (*rpc.ComputeHMACResp, error) {
	var resp rpc.ComputeHMACResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", req, &resp)
}

func (c *Client) BatchHMAC(ctx context.Context, req rpc.BatchHMACReq) (*rpc.BatchHMACResp, error) {
	var resp rpc.BatchHMACResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/hmac/batch", "hmac.batch", req, &resp)
}

func (c *Client) CreateWorkspaceKeys(ctx context.Context, workspaceID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: workspaceID}, &resp)
}

func (c *Client) DestroyWorkspaceKeys(ctx context.Context, workspaceID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/workspace/destroy", "workspace_keys.destroy", rpc.ScopeKeyReq{ScopeID: workspaceID}, &resp)
}

func (c *Client) CreateAccountKey(ctx context.Context, accountID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/account/create", "account_key.create", rpc.ScopeKeyReq{ScopeID: accountID}, &resp)
}

func (c *Client) DestroyAccountKey(ctx context.Context, accountID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/account/destroy", "account_key.destroy", rpc.ScopeKeyReq{ScopeID: accountID}, &resp)
}

func (c *Client) RotateKey(ctx context.Context, req rpc.RotateKeyReq) (*rpc.RotateKeyResp, error) {
	var resp rpc.RotateKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/key/rotate", "key.rotate", req, &resp)
}

func (c *Client) RewrapDEK(ctx context.Context, req rpc.RewrapDEKReq) (*rpc.RewrapDEKResp, error) {
	var resp rpc.RewrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/rewrap", "dek.rewrap", req, &resp)
}

func (c *Client) StoreSecret(ctx context.Context, req rpc.StoreSecretReq) (*rpc.StoreSecretResp, error) {
	var resp rpc.StoreSecretResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", req, &resp)
}

func (c *Client) DeleteSecret(ctx context.Context, req rpc.DeleteSecretReq) error {
	return c.uds.PostJSON(ctx, "/keys/v1/secret/delete", "secret.delete", req, nil)
}

func (c *Client) SetSecretStatus(ctx context.Context, req rpc.SetSecretStatusReq) (*rpc.SecretMetaResp, error) {
	var resp rpc.SecretMetaResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/secret/status", "secret.status", req, &resp)
}

func (c *Client) RevokeIdentity(ctx context.Context, req rpc.IdentityRevokeReq) (*rpc.IdentityRevokeResp, error) {
	var resp rpc.IdentityRevokeResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/identity/revoke", "identity.revoke", req, &resp)
}

func (c *Client) SignAuditTip(ctx context.Context, req rpc.SignAuditTipReq) (*rpc.SignAuditTipResp, error) {
	var resp rpc.SignAuditTipResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/audit/sign-tip", "audit.sign_tip", req, &resp)
}

func (c *Client) GetAuditPublicKey(ctx context.Context) (*rpc.AuditPublicKeyResp, error) {
	var resp rpc.AuditPublicKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/audit/pubkey", "audit_pubkey.get", map[string]any{}, &resp)
}
