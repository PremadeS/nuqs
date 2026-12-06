// Package mcp exposes Nuqs as a model-agnostic Model Context Protocol (MCP)
// server over stdio and HTTP+SSE. External offensive (redteam) and defensive
// (remediate) agents connect as MCP clients while Go enforces all scope,
// tier classification, human approval, and append-only audit controls.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/redteam"
	"github.com/nuqs-org/nuqs/internal/remediate"
	"github.com/nuqs-org/nuqs/internal/store"
)

// ProtocolVersion is the MCP specification version advertised during initialize.
const ProtocolVersion = "2025-03-26"

// JSON-RPC 2.0 standard error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// Config wires the underlying Nuqs services into the MCP server.
type Config struct {
	Version   string
	Store     *store.Store
	Approve   *approve.Service
	Redteam   *redteam.Service
	Remediate *remediate.Service
	// Scanner runs and saves scans for the scan.* tools. Nil leaves those
	// tools unregistered, so the server can only read scans a human started.
	Scanner Scanner
}

// Tool describes one MCP tool returned by tools/list.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ContentBlock is one MCP tool response content block.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallToolResult is the MCP tools/call response payload.
type CallToolResult struct {
	Content           []ContentBlock `json:"content"`
	StructuredContent any            `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolHandler func(ctx context.Context, raw json.RawMessage) (any, error)

type toolDef struct {
	Tool     Tool
	ReadOnly bool
	Handle   toolHandler
}

// Server handles MCP JSON-RPC 2.0 requests across stdio and HTTP+SSE transports.
type Server struct {
	version   string
	store     *store.Store
	approve   *approve.Service
	redteam   *redteam.Service
	remediate *remediate.Service
	scanner   Scanner

	tools  []toolDef
	byName map[string]toolDef

	sseMu    sync.Mutex
	sessions map[string]chan []byte
}

// New constructs a configured MCP Server with read, redteam, and remediate tools.
func New(cfg Config) *Server {
	ver := cfg.Version
	if ver == "" {
		ver = "dev"
	}
	s := &Server{
		version:   ver,
		store:     cfg.Store,
		approve:   cfg.Approve,
		redteam:   cfg.Redteam,
		remediate: cfg.Remediate,
		scanner:   cfg.Scanner,
		byName:    map[string]toolDef{},
		sessions:  map[string]chan []byte{},
	}
	s.registerTools()
	return s
}

func (s *Server) register(def toolDef) {
	s.tools = append(s.tools, def)
	s.byName[def.Tool.Name] = def
}

// Tools returns the list of MCP tools visible under the active safety policy.
func (s *Server) Tools() []Tool {
	readOnly := s.approve != nil && s.approve.Policy.ReadOnly
	out := make([]Tool, 0, len(s.tools))
	for _, d := range s.tools {
		if readOnly && !d.ReadOnly {
			continue
		}
		out = append(out, d.Tool)
	}
	return out
}

// HandleMessage processes one JSON-RPC 2.0 payload and returns the serialized
// response. For notifications (no id), ok is false and no response is emitted.
func (s *Server) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return mustMarshal(rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: codeParseError, Message: "invalid JSON: " + err.Error()},
		}), true
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return mustMarshal(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidRequest, Message: "jsonrpc must be 2.0"},
		}), true
	}
	if req.Method == "" {
		return mustMarshal(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidRequest, Message: "method is required"},
		}), true
	}

	// JSON-RPC notifications omit ID and receive no response.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		if req.Method == "notifications/initialized" || req.Method == "notifications/cancelled" {
			return nil, false
		}
		return nil, false
	}

	res, rpcErr := s.dispatch(ctx, req)
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res, Error: rpcErr}
	return mustMarshal(resp), true
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "nuqs-mcp",
				"version": s.version,
			},
		}, nil

	case "ping":
		return map[string]any{}, nil

	case "tools/list":
		return map[string]any{"tools": s.Tools()}, nil

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "invalid tools/call params: " + err.Error()}
		}
		def, ok := s.byName[params.Name]
		if !ok {
			return nil, &rpcError{Code: codeInvalidParams, Message: fmt.Sprintf("unknown tool %q", params.Name)}
		}
		if len(params.Arguments) == 0 {
			params.Arguments = json.RawMessage("{}")
		}
		// Enforce read-only policy even if a client calls a non-read tool directly.
		if s.approve != nil && s.approve.Policy.ReadOnly && !def.ReadOnly {
			s.approve.RecordOutcome("mcp-agent", params.Name, "", "", approve.Classify(params.Name, nil), false, "refused", approve.ErrReadOnly.Error())
			return errorToolResult(approve.ErrReadOnly), nil
		}
		val, err := def.Handle(ctx, params.Arguments)
		if err != nil {
			return errorToolResult(err), nil
		}
		return okToolResult(val), nil

	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: fmt.Sprintf("method %q not found", req.Method)}
	}
}

// ServeStdio runs the MCP server using newline-delimited JSON-RPC 2.0 over
// stdin and stdout until EOF or context cancellation.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var writeMu sync.Mutex

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		resp, ok := s.HandleMessage(ctx, line)
		if !ok {
			continue
		}
		writeMu.Lock()
		_, werr := out.Write(append(resp, '\n'))
		writeMu.Unlock()
		if werr != nil {
			return werr
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func okToolResult(val any) CallToolResult {
	b, _ := json.MarshalIndent(val, "", "  ")
	return CallToolResult{
		Content:           []ContentBlock{{Type: "text", Text: string(b)}},
		StructuredContent: val,
	}
}

func errorToolResult(err error) CallToolResult {
	payload := map[string]any{"error": err.Error()}
	b, _ := json.Marshal(payload)
	return CallToolResult{
		Content:           []ContentBlock{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
		IsError:           true,
	}
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"marshal error"}}`)
	}
	return b
}
