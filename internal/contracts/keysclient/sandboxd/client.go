// SPDX-License-Identifier: AGPL-3.0-only
// Package sandboxd provides the compile-time scoped keys client for the sandboxd role (OD-167).
package sandboxd

import (
	"context"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
)

type Client struct {
	uds *serviceauth.UDSClient
}

func New(uds *serviceauth.UDSClient) *Client { return &Client{uds: uds} }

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
