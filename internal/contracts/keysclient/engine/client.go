// SPDX-License-Identifier: AGPL-3.0-only
// Package engine provides the compile-time scoped keys client for the engine role (OD-167).
// Notice engine CANNOT unwrap Run keys or release secrets (ADR-015, OD-156).
package engine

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

func (c *Client) CreateRunKey(ctx context.Context, runID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: runID}, &resp)
}

func (c *Client) DestroyRunKey(ctx context.Context, runID string) (*rpc.ScopeKeyResp, error) {
	var resp rpc.ScopeKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/run/destroy", "run_key.destroy", rpc.ScopeKeyReq{ScopeID: runID}, &resp)
}

func (c *Client) GetGuardPublicKey(ctx context.Context) (*rpc.GuardPublicKeyResp, error) {
	var resp rpc.GuardPublicKeyResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/guard/pubkey", "guard_pubkey.get", struct{}{}, &resp)
}

func (c *Client) ComputeHMAC(ctx context.Context, req rpc.ComputeHMACReq) (*rpc.ComputeHMACResp, error) {
	var resp rpc.ComputeHMACResp
	return &resp, c.uds.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", req, &resp)
}
