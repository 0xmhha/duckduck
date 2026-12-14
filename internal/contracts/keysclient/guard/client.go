// SPDX-License-Identifier: AGPL-3.0-only
// Package guard provides the compile-time scoped keys client for the guard role (OD-167).
// Only guard may unwrap Run-scoped DEKs for D-53/D-55 (OD-156, ADR-015).
package guard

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

func (c *Client) GetGuardSigningKey(ctx context.Context) (*rpc.GuardSigningKeyResp, error) {
	var resp rpc.GuardSigningKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/guard/signkey", "guard_signkey.get", struct{}{}, &resp)
}

func (c *Client) ComputeHMAC(ctx context.Context, req rpc.ComputeHMACReq) (*rpc.ComputeHMACResp, error) {
	var resp rpc.ComputeHMACResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", req, &resp)
}
