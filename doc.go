// Package mcpoauth turns an HTTP MCP handler into an OAuth 2.1 resource server.
//
// The MCP authorization spec (2025-06-18 and later) makes an HTTP-based MCP
// server an OAuth 2.1 resource server. It must publish RFC 9728 protected
// resource metadata, validate the token audience per RFC 8707 so it cannot be
// used as a confused deputy, and emit a WWW-Authenticate challenge on 401. The
// MCP Go SDK ships the low-level pieces (auth.RequireBearerToken,
// auth.ProtectedResourceMetadataHandler, the auth.TokenVerifier type); this
// package wires them together and adds a JWKS-backed JWT verifier, per-tool
// scope enforcement, and audit logging from its sibling packages.
//
// Handler returns an http.Handler that serves the protected-resource metadata
// document and gates every other request behind bearer-token verification. It
// is deliberately small: token issuance stays with your identity provider
// (Keycloak, Auth0, and the like), and scope enforcement and auditing are
// applied as MCP middleware on the server, not here.
package mcpoauth
