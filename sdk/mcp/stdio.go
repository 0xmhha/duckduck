// SPDX-License-Identifier: Apache-2.0

// Package mcp implements a minimal zero-dependency JSON-RPC 2.0 MCP stdio
// frame codec, client, and server restricted to tool discovery and invocation
// (tools/list and tools/call per F-610 MUST 8 / OD-13).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

const (
	// JSONRPCVersion is the required JSON-RPC protocol version.
	JSONRPCVersion = "2.0"

	// MethodToolsList lists tools exposed by an MCP plugin server.
	MethodToolsList = "tools/list"

	// MethodToolsCall invokes a tool on an MCP plugin server.
	MethodToolsCall = "tools/call"

	// MaxFrameBytes bounds the maximum serialized MCP stdio frame size (4 MiB).
	MaxFrameBytes = 4 * 1024 * 1024
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Sentinel errors returned by frame encoding/decoding and client calls.
var (
	ErrFrameTooLarge  = errors.New("mcp frame exceeds MaxFrameBytes")
	ErrInvalidVersion = errors.New("invalid jsonrpc version: expected 2.0")
	ErrIDMismatch     = errors.New("jsonrpc response id does not match request id")
	ErrEmptyFrame     = errors.New("empty mcp frame")
)

// Request is a JSON-RPC 2.0 request envelope.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response envelope.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

// ToolDefinition describes an MCP tool returned by tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// ListToolsRequest carries optional pagination parameters for tools/list.
type ListToolsRequest struct {
	Cursor string `json:"cursor,omitempty"`
}

// ListToolsResponse holds the tools returned by tools/list.
type ListToolsResponse struct {
	Tools      []ToolDefinition `json:"tools"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// CallToolRequest represents params for tools/call.
type CallToolRequest struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// ContentItem represents a single structured content chunk returned by tools/call.
type ContentItem struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	MIMEType string `json:"mimeType,omitempty"`
	Data     string `json:"data,omitempty"`
}

// CallToolResponse represents the result of tools/call.
type CallToolResponse struct {
	Content []ContentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// EncodeFrame marshals msg as a single newline-delimited JSON-RPC 2.0 frame
// (MCP stdio transport) and writes it to w.
func EncodeFrame(w io.Writer, msg any) error {
	if w == nil {
		return errors.New("nil writer")
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal mcp frame: %w", err)
	}
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}
	if bytes.IndexByte(payload, '\n') != -1 || bytes.IndexByte(payload, '\r') != -1 {
		return errors.New("mcp frame contains unescaped newline")
	}
	frame := make([]byte, len(payload)+1)
	copy(frame, payload)
	frame[len(payload)] = '\n'
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("write mcp frame: %w", err)
	}
	return nil
}

// DecodeFrame reads one JSON-RPC 2.0 frame from r into dst.
// Supports both standard MCP newline-delimited JSON and Content-Length headers,
// strictly bounded by MaxFrameBytes.
func DecodeFrame(r *bufio.Reader, dst any) error {
	if r == nil {
		return errors.New("nil reader")
	}
	for {
		line, err := readBoundedLine(r, MaxFrameBytes)
		if err != nil {
			return err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Support LSP/Content-Length framed JSON-RPC peers as well as standard NDJSON.
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			lengthStr := strings.TrimSpace(trimmed[len("content-length:"):])
			n, convErr := strconv.Atoi(lengthStr)
			if convErr != nil || n <= 0 {
				return fmt.Errorf("%w: invalid Content-Length %q", ErrEmptyFrame, lengthStr)
			}
			if n > MaxFrameBytes {
				return fmt.Errorf("%w: Content-Length %d", ErrFrameTooLarge, n)
			}
			// Drain remaining headers until blank separator line.
			for {
				hdr, hdrErr := readBoundedLine(r, 8192)
				if hdrErr != nil {
					return hdrErr
				}
				if strings.TrimSpace(hdr) == "" {
					break
				}
			}
			body := make([]byte, n)
			if _, readErr := io.ReadFull(r, body); readErr != nil {
				return readErr
			}
			if err := json.Unmarshal(body, dst); err != nil {
				return fmt.Errorf("unmarshal mcp frame: %w", err)
			}
			return nil
		}

		if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
			return fmt.Errorf("unmarshal mcp frame: %w", err)
		}
		return nil
	}
}

func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
		if buf.Len()+len(frag) > limit {
			return "", ErrFrameTooLarge
		}
		buf.Write(frag)
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

// Client speaks JSON-RPC 2.0 MCP over a stdio pair.
type Client struct {
	mu     sync.Mutex
	reader *bufio.Reader
	writer io.Writer
	nextID int64
}

// NewClient creates a new MCP stdio Client over r (server stdout) and w (server stdin).
func NewClient(r io.Reader, w io.Writer) *Client {
	return &Client{
		reader: bufio.NewReaderSize(r, 64*1024),
		writer: w,
	}
}

// ListTools invokes tools/list on the connected MCP server.
func (c *Client) ListTools(ctx context.Context) (*ListToolsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out ListToolsResponse
	if err := c.call(ctx, MethodToolsList, ListToolsRequest{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CallTool invokes tools/call on the connected MCP server.
func (c *Client) CallTool(ctx context.Context, req CallToolRequest) (*CallToolResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, errors.New("tool name is required")
	}
	var out CallToolResponse
	if err := c.call(ctx, MethodToolsCall, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) call(ctx context.Context, method string, params any, resultDst any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	c.nextID++
	idRaw := json.RawMessage(strconv.FormatInt(c.nextID, 10))
	paramsRaw, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("marshal params for %s: %w", method, err)
	}

	req := Request{
		JSONRPC: JSONRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  paramsRaw,
	}
	if err := EncodeFrame(c.writer, req); err != nil {
		return err
	}

	var resp Response
	if err := DecodeFrame(c.reader, &resp); err != nil {
		return err
	}
	if resp.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("%w: got %q", ErrInvalidVersion, resp.JSONRPC)
	}
	if !bytes.Equal(bytes.TrimSpace(resp.ID), idRaw) {
		return fmt.Errorf("%w: sent %s, got %s", ErrIDMismatch, string(idRaw), string(resp.ID))
	}
	if resp.Error != nil {
		return resp.Error
	}
	if resultDst != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, resultDst); err != nil {
			return fmt.Errorf("unmarshal result for %s: %w", method, err)
		}
	}
	return nil
}

// ToolHandler executes a named tool call on an MCP plugin server.
type ToolHandler func(ctx context.Context, req CallToolRequest) (*CallToolResponse, error)

// Server handles JSON-RPC 2.0 MCP stdio requests for DuckDuck plugins.
// Per F-610 MUST 8, only tools/list and tools/call are exposed; all other methods
// (including model sampling or elicitation) are rejected fail-closed.
type Server struct {
	tools   []ToolDefinition
	handler ToolHandler
}

// NewServer creates a Server with a fixed tool catalog and handler.
func NewServer(tools []ToolDefinition, handler ToolHandler) *Server {
	copied := make([]ToolDefinition, len(tools))
	copy(copied, tools)
	return &Server{
		tools:   copied,
		handler: handler,
	}
}

// HandleRequest dispatches a single JSON-RPC 2.0 MCP request.
func (s *Server) HandleRequest(ctx context.Context, req *Request) *Response {
	if req == nil || req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		return &Response{
			JSONRPC: JSONRPCVersion,
			Error: &RPCError{
				Code:    CodeInvalidRequest,
				Message: "invalid JSON-RPC 2.0 request",
			},
		}
	}

	switch req.Method {
	case MethodToolsList:
		resBytes, err := json.Marshal(ListToolsResponse{Tools: s.tools})
		if err != nil {
			return errorResponse(req.ID, CodeInternalError, "failed to encode tool list")
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result:  resBytes,
		}

	case MethodToolsCall:
		if s.handler == nil {
			return errorResponse(req.ID, CodeInternalError, "tool handler not configured")
		}
		var callReq CallToolRequest
		if len(req.Params) == 0 {
			return errorResponse(req.ID, CodeInvalidParams, "missing params")
		}
		if err := json.Unmarshal(req.Params, &callReq); err != nil {
			return errorResponse(req.ID, CodeInvalidParams, "malformed call params")
		}
		if strings.TrimSpace(callReq.Name) == "" {
			return errorResponse(req.ID, CodeInvalidParams, "tool name is required")
		}
		callResp, err := s.handler(ctx, callReq)
		if err != nil {
			return errorResponse(req.ID, CodeInternalError, err.Error())
		}
		if callResp == nil {
			callResp = &CallToolResponse{Content: []ContentItem{}}
		}
		resBytes, err := json.Marshal(callResp)
		if err != nil {
			return errorResponse(req.ID, CodeInternalError, "failed to encode tool result")
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result:  resBytes,
		}

	default:
		// F-610 MUST 8 & MUST NOT 2: only tools/list and tools/call are allowed.
		return errorResponse(req.ID, CodeMethodNotFound, fmt.Sprintf("method %q is not supported", req.Method))
	}
}

// Serve runs the stdio request/response loop until EOF or context cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var req Request
		err := DecodeFrame(br, &req)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			resp := errorResponse(nil, CodeParseError, err.Error())
			if encErr := EncodeFrame(w, resp); encErr != nil {
				return encErr
			}
			if errors.Is(err, ErrFrameTooLarge) {
				return err
			}
			continue
		}
		resp := s.HandleRequest(ctx, &req)
		if err := EncodeFrame(w, resp); err != nil {
			return err
		}
	}
}

func errorResponse(id json.RawMessage, code int, message string) *Response {
	return &Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
}
