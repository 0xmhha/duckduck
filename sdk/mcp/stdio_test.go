// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestEncodeDecodeFrame_NDJSONAndContentLength(t *testing.T) {
	t.Run("NDJSON round-trip", func(t *testing.T) {
		var buf bytes.Buffer
		in := Request{
			JSONRPC: JSONRPCVersion,
			ID:      json.RawMessage(`1`),
			Method:  MethodToolsCall,
			Params:  json.RawMessage(`{"name":"echo","arguments":{"text":"hello"}}`),
		}
		if err := EncodeFrame(&buf, in); err != nil {
			t.Fatalf("EncodeFrame: %v", err)
		}
		if !strings.HasSuffix(buf.String(), "\n") {
			t.Fatalf("expected trailing newline in NDJSON frame")
		}
		var out Request
		if err := DecodeFrame(bufio.NewReader(&buf), &out); err != nil {
			t.Fatalf("DecodeFrame: %v", err)
		}
		if out.Method != in.Method || string(out.ID) != "1" {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
		}
	})

	t.Run("Content-Length framed decode", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}`
		framed := fmt.Sprintf("Content-Length: %d\r\nContent-Type: application/json\r\n\r\n%s", len(body), body)
		var out Request
		if err := DecodeFrame(bufio.NewReader(strings.NewReader(framed)), &out); err != nil {
			t.Fatalf("DecodeFrame(Content-Length): %v", err)
		}
		if out.Method != MethodToolsList || string(out.ID) != "7" {
			t.Fatalf("unexpected decoded request: %+v", out)
		}
	})

	t.Run("oversized frame rejected", func(t *testing.T) {
		huge := map[string]string{"blob": strings.Repeat("a", MaxFrameBytes+10)}
		var buf bytes.Buffer
		if err := EncodeFrame(&buf, huge); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("EncodeFrame oversized: got %v, want ErrFrameTooLarge", err)
		}

		framed := fmt.Sprintf("Content-Length: %d\r\n\r\n{}", MaxFrameBytes+1)
		var dst Request
		if err := DecodeFrame(bufio.NewReader(strings.NewReader(framed)), &dst); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeFrame oversized Content-Length: got %v, want ErrFrameTooLarge", err)
		}
	})
}

func TestClientServer_ListToolsAndCallTool(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	tools := []ToolDefinition{
		{
			Name:        "weather.lookup",
			Description: "Returns current forecast for a city.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"city": map[string]any{"type": "string"},
				},
				"required": []string{"city"},
			},
		},
	}

	srv := NewServer(tools, func(ctx context.Context, req CallToolRequest) (*CallToolResponse, error) {
		if req.Name != "weather.lookup" {
			return nil, fmt.Errorf("unknown tool %q", req.Name)
		}
		city, _ := req.Arguments["city"].(string)
		return &CallToolResponse{
			Content: []ContentItem{
				{Type: "text", Text: "Sunny in " + city},
			},
		}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx, c2sR, s2cW)
	}()

	client := NewClient(s2cR, c2sW)

	listed, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(listed.Tools) != 1 || listed.Tools[0].Name != "weather.lookup" {
		t.Fatalf("unexpected tools list: %+v", listed.Tools)
	}

	callResp, err := client.CallTool(ctx, CallToolRequest{
		Name:      "weather.lookup",
		Arguments: map[string]any{"city": "Seoul"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if callResp.IsError || len(callResp.Content) != 1 || callResp.Content[0].Text != "Sunny in Seoul" {
		t.Fatalf("unexpected tool result: %+v", callResp)
	}

	// Calling unknown tool propagates structured RPCError.
	_, err = client.CallTool(ctx, CallToolRequest{Name: "nonexistent"})
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInternalError {
		t.Fatalf("expected RPCError(CodeInternalError), got: %v", err)
	}

	_ = c2sW.Close()
	_ = s2cR.Close()
	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("server exited with error: %v", srvErr)
	}
}

func TestServer_RejectsDisallowedMCPMethods(t *testing.T) {
	srv := NewServer(nil, nil)

	// Per F-610 MUST 8 / MUST NOT 2, plugin servers must NOT support sampling or arbitrary methods.
	resp := srv.HandleRequest(context.Background(), &Request{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(`99`),
		Method:  "sampling/createMessage",
	})
	if resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
		t.Fatalf("expected CodeMethodNotFound for sampling/createMessage, got: %+v", resp)
	}

	// Invalid JSON-RPC version rejected.
	badVer := srv.HandleRequest(context.Background(), &Request{
		JSONRPC: "1.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
	})
	if badVer.Error == nil || badVer.Error.Code != CodeInvalidRequest {
		t.Fatalf("expected CodeInvalidRequest for jsonrpc 1.0, got: %+v", badVer)
	}
}

func TestClient_RejectsMismatchedIDAndBadVersion(t *testing.T) {
	t.Run("id mismatch", func(t *testing.T) {
		var out bytes.Buffer
		respLine := `{"jsonrpc":"2.0","id":999,"result":{"tools":[]}}` + "\n"
		client := NewClient(strings.NewReader(respLine), &out)
		if _, err := client.ListTools(context.Background()); !errors.Is(err, ErrIDMismatch) {
			t.Fatalf("expected ErrIDMismatch, got: %v", err)
		}
	})

	t.Run("invalid jsonrpc version", func(t *testing.T) {
		var out bytes.Buffer
		respLine := `{"jsonrpc":"1.0","id":1,"result":{"tools":[]}}` + "\n"
		client := NewClient(strings.NewReader(respLine), &out)
		if _, err := client.ListTools(context.Background()); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("expected ErrInvalidVersion, got: %v", err)
		}
	})
}
