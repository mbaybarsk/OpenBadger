package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type contextKey string

const adminAccessContextKey contextKey = "mcp_admin_access"

// WithAdminAccess records on ctx whether the caller has admin privileges
// (allowing admin-only tools to be listed and invoked).
func WithAdminAccess(ctx context.Context, isAdmin bool) context.Context {
	return context.WithValue(ctx, adminAccessContextKey, isAdmin)
}

// HasAdminAccess reports whether ctx grants admin access. Defaults to false.
func HasAdminAccess(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	allowed, _ := ctx.Value(adminAccessContextKey).(bool)
	return allowed
}

// ToolHandler executes a registered MCP tool.
type ToolHandler func(ctx context.Context, args json.RawMessage) (CallToolResult, error)

// ToolDef pairs a tool definition with its authorization requirement and handler.
type ToolDef struct {
	Tool          Tool
	RequiresAdmin bool
	Handler       ToolHandler
}

// ResourceHandler reads a static MCP resource.
type ResourceHandler func(ctx context.Context, uri string) (ResourceContents, error)

// ResourceDef pairs a resource descriptor with its reader.
type ResourceDef struct {
	Resource Resource
	Handler  ResourceHandler
}

// ResourceTemplateDef pairs a URI template descriptor with its matcher and reader.
type ResourceTemplateDef struct {
	Template ResourceTemplate
	Match    func(uri string) (map[string]string, bool)
	Handler  func(ctx context.Context, uri string, vars map[string]string) (ResourceContents, error)
}

// PromptDef pairs a prompt descriptor with its renderer.
type PromptDef struct {
	Prompt  Prompt
	Handler func(ctx context.Context, args map[string]string) (GetPromptResult, error)
}

// Server is a pure-Go Model Context Protocol server supporting tools,
// resources, resource templates, and prompts over JSON-RPC 2.0.
type Server struct {
	info         ServerInfo
	instructions string

	toolOrder []string
	tools     map[string]ToolDef

	resourceOrder []string
	resources     map[string]ResourceDef

	templates []ResourceTemplateDef

	promptOrder []string
	prompts     map[string]PromptDef
}

// NewServer creates a new MCP Server with the provided metadata and instructions.
func NewServer(info ServerInfo, instructions string) *Server {
	return &Server{
		info:         info,
		instructions: strings.TrimSpace(instructions),
		tools:        make(map[string]ToolDef),
		resources:    make(map[string]ResourceDef),
		prompts:      make(map[string]PromptDef),
	}
}

// Info returns the server's name and version metadata.
func (s *Server) Info() ServerInfo {
	return s.info
}

// RegisterTool registers a tool preserving registration order.
func (s *Server) RegisterTool(def ToolDef) {
	name := strings.TrimSpace(def.Tool.Name)
	if name == "" || def.Handler == nil {
		return
	}
	def.Tool.Name = name
	if def.Tool.InputSchema == nil {
		def.Tool.InputSchema = map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		}
	}
	if _, exists := s.tools[name]; !exists {
		s.toolOrder = append(s.toolOrder, name)
	}
	s.tools[name] = def
}

// RegisterResource registers a static resource preserving registration order.
func (s *Server) RegisterResource(def ResourceDef) {
	uri := strings.TrimSpace(def.Resource.URI)
	if uri == "" || def.Handler == nil {
		return
	}
	def.Resource.URI = uri
	if _, exists := s.resources[uri]; !exists {
		s.resourceOrder = append(s.resourceOrder, uri)
	}
	s.resources[uri] = def
}

// RegisterResourceTemplate registers a dynamic URI template resource.
func (s *Server) RegisterResourceTemplate(def ResourceTemplateDef) {
	if strings.TrimSpace(def.Template.URITemplate) == "" || def.Match == nil || def.Handler == nil {
		return
	}
	s.templates = append(s.templates, def)
}

// RegisterPrompt registers a prompt preserving registration order.
func (s *Server) RegisterPrompt(def PromptDef) {
	name := strings.TrimSpace(def.Prompt.Name)
	if name == "" || def.Handler == nil {
		return
	}
	def.Prompt.Name = name
	if _, exists := s.prompts[name]; !exists {
		s.promptOrder = append(s.promptOrder, name)
	}
	s.prompts[name] = def
}

// HandleMessage processes a single JSON-RPC 2.0 object or batch array.
// It returns (nil, false, nil) when the input contained only notifications.
func (s *Server) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool, error) {
	return s.handleMessageWithMeta(ctx, raw)
}

func (s *Server) handleMessageWithMeta(ctx context.Context, raw []byte) ([]byte, bool, error) {
	respBytes, hasResp, _, _, err := s.handleMessageDetailed(ctx, raw)
	return respBytes, hasResp, err
}

func (s *Server) handleMessageDetailed(ctx context.Context, raw []byte) (respBytes []byte, hasResp bool, isInit bool, negotiatedVersion string, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		out, mErr := marshalResponse(errorResponse(nil, ErrCodeInvalidRequest, "empty request"))
		return out, true, false, "", mErr
	}

	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			out, mErr := marshalResponse(errorResponse(nil, ErrCodeParseError, fmt.Sprintf("parse error: %v", err)))
			return out, true, false, "", mErr
		}
		if len(batch) == 0 {
			out, mErr := marshalResponse(errorResponse(nil, ErrCodeInvalidRequest, "empty batch"))
			return out, true, false, "", mErr
		}

		responses := make([]Response, 0, len(batch))
		for _, item := range batch {
			resp, ok, itemInit, itemVer := s.handleSingle(ctx, item)
			if itemInit {
				isInit = true
				negotiatedVersion = itemVer
			}
			if ok {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			return nil, false, isInit, negotiatedVersion, nil
		}
		out, mErr := json.Marshal(responses)
		return out, true, isInit, negotiatedVersion, mErr
	}

	resp, ok, itemInit, itemVer := s.handleSingle(ctx, trimmed)
	if !ok {
		return nil, false, itemInit, itemVer, nil
	}
	out, mErr := marshalResponse(resp)
	return out, true, itemInit, itemVer, mErr
}

func (s *Server) handleSingle(ctx context.Context, raw []byte) (resp Response, hasResp bool, isInit bool, negotiatedVersion string) {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorResponse(nil, ErrCodeParseError, fmt.Sprintf("parse error: %v", err)), true, false, ""
	}
	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		return errorResponse(req.ID, ErrCodeInvalidRequest, "invalid json-rpc request"), true, false, ""
	}

	// Notifications have no id or begin with "notifications/".
	isNotification := isEmptyID(req.ID) || strings.HasPrefix(req.Method, "notifications/")
	if strings.HasPrefix(req.Method, "notifications/") {
		return Response{}, false, false, ""
	}
	if isNotification {
		return Response{}, false, false, ""
	}

	switch req.Method {
	case "initialize":
		var params InitializeParams
		if len(bytes.TrimSpace(req.Params)) > 0 {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return errorResponse(req.ID, ErrCodeInvalidParams, fmt.Sprintf("invalid initialize params: %v", err)), true, false, ""
			}
		}
		version := NegotiateProtocolVersion(params.ProtocolVersion)
		result := InitializeResult{
			ProtocolVersion: version,
			Capabilities:    s.capabilities(),
			ServerInfo:      s.info,
			Instructions:    s.instructions,
		}
		return okResponse(req.ID, result), true, true, version

	case "ping":
		return okResponse(req.ID, map[string]any{}), true, false, ""

	case "tools/list":
		isAdmin := HasAdminAccess(ctx)
		tools := make([]Tool, 0, len(s.toolOrder))
		for _, name := range s.toolOrder {
			def := s.tools[name]
			if def.RequiresAdmin && !isAdmin {
				continue
			}
			tools = append(tools, def.Tool)
		}
		return okResponse(req.ID, map[string]any{"tools": tools}), true, false, ""

	case "tools/call":
		var params CallToolParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errorResponse(req.ID, ErrCodeInvalidParams, fmt.Sprintf("invalid tools/call params: %v", err)), true, false, ""
		}
		name := strings.TrimSpace(params.Name)
		def, exists := s.tools[name]
		if !exists {
			return errorResponse(req.ID, ErrCodeMethodNotFound, fmt.Sprintf("unknown tool %q", name)), true, false, ""
		}
		if def.RequiresAdmin && !HasAdminAccess(ctx) {
			return okResponse(req.ID, ErrorResult(fmt.Sprintf("insufficient token scope: admin scope is required for tool %q", name))), true, false, ""
		}
		args := params.Arguments
		if len(bytes.TrimSpace(args)) == 0 {
			args = json.RawMessage(`{}`)
		}
		result, err := def.Handler(ctx, args)
		if err != nil {
			return okResponse(req.ID, ErrorResult(err.Error())), true, false, ""
		}
		return okResponse(req.ID, result), true, false, ""

	case "resources/list":
		resources := make([]Resource, 0, len(s.resourceOrder))
		for _, uri := range s.resourceOrder {
			resources = append(resources, s.resources[uri].Resource)
		}
		return okResponse(req.ID, map[string]any{"resources": resources}), true, false, ""

	case "resources/templates/list":
		templates := make([]ResourceTemplate, 0, len(s.templates))
		for _, tpl := range s.templates {
			templates = append(templates, tpl.Template)
		}
		return okResponse(req.ID, map[string]any{"resourceTemplates": templates}), true, false, ""

	case "resources/read":
		var params ReadResourceParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errorResponse(req.ID, ErrCodeInvalidParams, fmt.Sprintf("invalid resources/read params: %v", err)), true, false, ""
		}
		uri := strings.TrimSpace(params.URI)
		if uri == "" {
			return errorResponse(req.ID, ErrCodeInvalidParams, "resource uri is required"), true, false, ""
		}
		if def, ok := s.resources[uri]; ok {
			content, err := def.Handler(ctx, uri)
			if err != nil {
				return errorResponse(req.ID, ErrCodeInternalError, err.Error()), true, false, ""
			}
			return okResponse(req.ID, map[string]any{"contents": []ResourceContents{content}}), true, false, ""
		}
		for _, tpl := range s.templates {
			if vars, ok := tpl.Match(uri); ok {
				content, err := tpl.Handler(ctx, uri, vars)
				if err != nil {
					return errorResponse(req.ID, ErrCodeInternalError, err.Error()), true, false, ""
				}
				return okResponse(req.ID, map[string]any{"contents": []ResourceContents{content}}), true, false, ""
			}
		}
		return errorResponse(req.ID, -32002, fmt.Sprintf("resource not found: %s", uri)), true, false, ""

	case "prompts/list":
		prompts := make([]Prompt, 0, len(s.promptOrder))
		for _, name := range s.promptOrder {
			prompts = append(prompts, s.prompts[name].Prompt)
		}
		return okResponse(req.ID, map[string]any{"prompts": prompts}), true, false, ""

	case "prompts/get":
		var params GetPromptParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errorResponse(req.ID, ErrCodeInvalidParams, fmt.Sprintf("invalid prompts/get params: %v", err)), true, false, ""
		}
		name := strings.TrimSpace(params.Name)
		def, exists := s.prompts[name]
		if !exists {
			return errorResponse(req.ID, ErrCodeInvalidParams, fmt.Sprintf("unknown prompt %q", name)), true, false, ""
		}
		result, err := def.Handler(ctx, params.Arguments)
		if err != nil {
			return errorResponse(req.ID, ErrCodeInvalidParams, err.Error()), true, false, ""
		}
		return okResponse(req.ID, result), true, false, ""

	default:
		return errorResponse(req.ID, ErrCodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method)), true, false, ""
	}
}

func (s *Server) capabilities() ServerCapabilities {
	caps := ServerCapabilities{}
	if len(s.tools) > 0 {
		caps.Tools = &ToolsCapability{}
	}
	if len(s.resources) > 0 || len(s.templates) > 0 {
		caps.Resources = &ResourcesCapability{}
	}
	if len(s.prompts) > 0 {
		caps.Prompts = &PromptsCapability{}
	}
	return caps
}

func isEmptyID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func okResponse(id json.RawMessage, result any) Response {
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      append(json.RawMessage(nil), id...),
		Result:  result,
	}
}

func errorResponse(id json.RawMessage, code int, message string) Response {
	respID := json.RawMessage("null")
	if len(bytes.TrimSpace(id)) > 0 {
		respID = append(json.RawMessage(nil), bytes.TrimSpace(id)...)
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      respID,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
}

func marshalResponse(resp Response) ([]byte, error) {
	return json.Marshal(resp)
}
