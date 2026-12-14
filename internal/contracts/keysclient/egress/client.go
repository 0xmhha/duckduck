// SPDX-License-Identifier: AGPL-3.0-only
// Package egress provides the compile-time scoped keys client for the egress role (OD-167).
// Only egress may call ReleaseSecret (DP-09, ADR-014).
package egress

import (
	"context"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
)

type Client struct {
	uds *serviceauth.UDSClient
}

func New(uds *serviceauth.UDSClient) *Client { return &Client{uds: uds} }

func (c *Client) ReleaseSecret(ctx context.Context, req rpc.ReleaseSecretReq) (*rpc.ReleaseSecretResp, error) {
	var resp rpc.ReleaseSecretResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", req, &resp)
}

func (c *Client) GetGuardPublicKey(ctx context.Context) (*rpc.GuardPublicKeyResp, error) {
	var resp rpc.GuardPublicKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/guard/pubkey", "guard_pubkey.get", struct{}{}, &resp)
}

func (c *Client) WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error) {
	var resp rpc.WrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", req, &resp)
}

func (c *Client) UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error) {
	var resp rpc.UnwrapDEKResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", req, &resp)
}
