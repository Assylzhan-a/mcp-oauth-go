# mcp-oauth-go

OAuth 2.1 resource-server toolkit for Go MCP servers: audience-validated JWT
verification, per-tool scope enforcement, per-subject rate limiting, and
per-call audit logging on top of the official
[MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk).

## Why

The MCP authorization spec (2025-06-18 and later) makes an HTTP-based MCP server
an OAuth 2.1 *resource server*. It must serve [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
protected-resource metadata, validate the token audience per
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) so it cannot be turned into a
confused deputy, and return a correct `WWW-Authenticate` challenge on 401. The Go
SDK ships the low-level parts (`auth.RequireBearerToken`, a `TokenVerifier`
function type, and `auth.ProtectedResourceMetadataHandler`) but leaves three gaps
that every deployment ends up re-solving: an actual token verifier, a way to map
"which scope does tool X need" and enforce it inside the session, and an audit
trail of who called what. This library fills those three gaps and nothing else.
It is not an authorization server - token issuance stays with your identity
provider (Keycloak, Auth0, and the like); a dev issuer is bundled only for local
development.

## What the MCP auth spec requires, and who provides it

| Requirement                              | Reference        | Who provides it                          |
| ---------------------------------------- | ---------------- | ---------------------------------------- |
| Protected-resource metadata endpoint     | RFC 9728         | SDK handler, wired up by `mcpoauth`      |
| Token audience validation (no passthrough)| RFC 8707         | this library (`jwtverify`)               |
| `WWW-Authenticate` challenge on 401       | RFC 9728 / 6750  | SDK `RequireBearerToken`, wired by `mcpoauth` |
| JWT signature / issuer / expiry checks    | RFC 7519 / 7515  | this library (`jwtverify`)               |
| Per-tool scope enforcement                | application-level| this library (`toolscope`)               |
| Per-call audit trail                      | operational      | this library (`audit`)                   |
| Per-subject rate limit, body size cap     | operational      | this library (`ratelimit`, `mcpoauth`)   |
| Token issuance                            | RFC 6749         | your IdP (or the bundled dev issuer)     |

## Install

```
go get github.com/Assylzhan-a/mcp-oauth-go
```

Two dependencies, both load-bearing: the MCP Go SDK (`v1.6.1`) and
`github.com/golang-jwt/jwt/v5` for JWT parsing and dev-issuer signing. JWKS
parsing uses only the standard library.

## Quickstart

The example `notes-server` exposes three tools (`list_notes` needs `notes:read`;
`add_note` and `delete_note` need `notes:write`) over streamable HTTP, behind
this toolkit. The bundled `devissuer` mints tokens so you can run it without an
identity provider.

Terminal A - start the dev issuer:

```
go run ./cmd/devissuer --addr :9000
```

Terminal B - start the notes server (it discovers the issuer's JWKS at startup):

```
go run ./cmd/notes-server --addr :8080 --issuer http://localhost:9000 --resource http://localhost:8080
```

Terminal C - read the protected-resource metadata:

```
$ curl -s http://localhost:8080/.well-known/oauth-protected-resource
{"resource":"http://localhost:8080","authorization_servers":["http://localhost:9000"],"scopes_supported":["notes:read","notes:write"],"bearer_methods_supported":["header"]}
```

Call the MCP endpoint without a token - the server answers 401 and points the
client at the metadata document:

```
$ curl -s -i -X POST http://localhost:8080/ \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
HTTP/1.1 401 Unauthorized
Www-Authenticate: Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"

no bearer token
```

Get a token scoped for writing, bound to the resource (the `resource` parameter
becomes the token audience - that is the RFC 8707 binding):

```
TOKEN=$(curl -s -X POST http://localhost:9000/token \
  -d grant_type=client_credentials -d client_id=demo \
  -d 'scope=notes:read notes:write' \
  --data-urlencode 'resource=http://localhost:8080' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```

Streamable HTTP is a session protocol: initialize once to get a session id, then
call a tool. This block does the full handshake and adds a note:

```
SID=$(curl -s -D - -o /dev/null -X POST http://localhost:8080/ \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' \
  | awk 'tolower($1)=="mcp-session-id:"{print $2}' | tr -d '\r')

curl -s -o /dev/null -X POST http://localhost:8080/ \
  -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: $SID" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

curl -s -X POST http://localhost:8080/ \
  -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: $SID" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_note","arguments":{"title":"hi","text":"there"}}}'
```

```
event: message
data: {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"created note 1"}],"structuredContent":{"id":"1","text":"there","title":"hi"}}}
```

A token with only `notes:read` is refused by `add_note`, and the refusal names
the missing scope so an MCP client (including an LLM agent) can see it inline:

```
event: message
data: {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"access denied: tool \"add_note\" requires scope [notes:write]; token is missing [notes:write]"}],"isError":true}}
```

The same read-only caller sees a filtered `tools/list` - only `list_notes`, the
one tool its scopes permit. Meanwhile the server logs one audit line per call:

```
level=INFO msg="mcp tool call" tool=add_note subject=demo   scopes="[notes:read notes:write]" duration_ms=0 outcome=ok
level=INFO msg="mcp tool call" tool=add_note subject=reader scopes=[notes:read]                duration_ms=0 outcome=denied error="access denied: tool \"add_note\" requires scope [notes:write]; token is missing [notes:write]"
```

The `e2e_test.go` test drives this whole path in one process using the SDK's own
MCP client; it is the executable version of this quickstart.

## Library usage

```go
// Verify tokens issued by your IdP against its JWKS.
verifier, err := jwtverify.New(ctx, jwtverify.Options{
    Issuer:   "https://issuer.example.com",
    Audience: "https://mcp.example.com",   // this server's canonical resource URI
    JWKSURL:  "https://issuer.example.com/jwks",
})

// Map tools to required scopes.
policy := toolscope.New().
    Require("list_notes", "notes:read").
    Require("add_note", "notes:write").
    DenyUnlisted()

// Audit every tool call.
auditor := audit.New(slog.Default())

// Throttle per token subject: 10 sustained requests/second, burst of 20.
limiter, err := ratelimit.New(ratelimit.Options{RPS: 10, Burst: 20})

server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1.0.0"}, nil)
// Audit is added first so it sits outside the scope enforcer and can record denials.
server.AddReceivingMiddleware(auditor.Middleware(), policy.Middleware())
// ... register tools ...

streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)

// Wrap it as an OAuth resource server: metadata endpoint + bearer-token gate.
handler, err := mcpoauth.Handler(ctx, streamable, mcpoauth.Config{
    Issuer:          "https://issuer.example.com",
    ResourceURL:     "https://mcp.example.com",
    ScopesSupported: []string{"notes:read", "notes:write"},
    Verifier:        verifier.Verify, // omit to have mcpoauth build the verifier for you
    RateLimit:       limiter,         // optional; throttled requests get 429 + Retry-After
    // MaxBodyBytes defaults to 1 MiB; negative disables the cap.
})
```

## Architecture

Request path (the audit middleware wraps the scope enforcer so it can log
denials that the enforcer produces):

```
client
  |  Authorization: Bearer <JWT>
  v
mcpoauth.Handler (http.Handler)
  +- GET /.well-known/oauth-protected-resource -> RFC 9728 metadata (SDK)
  \- everything else -> body size cap (413 before any token work)
                          v
                        auth.RequireBearerToken(verifier)
                          |  verifier = jwtverify.Verifier
                          |            (JWKS cache; iss / aud / exp / alg checks)
                          v
                        ratelimit.Middleware  (per-subject bucket; 429 + Retry-After)
                          v
                        StreamableHTTPHandler  (attaches TokenInfo per request)
                          v
                        mcp.Server
                          \- audit.Middleware -> toolscope.Middleware -> tool handler
```

Packages:

- `mcpoauth` (root) - glue: builds the metadata endpoint and the bearer-token gate.
- `jwtverify` - JWKS-backed `auth.TokenVerifier`.
- `toolscope` - per-tool scope policy and enforcement middleware.
- `audit` - one structured log line per tool call.
- `ratelimit` - per-subject token-bucket limiter, keyed by the verified token subject.
- `devissuer` + `cmd/devissuer` - the local dev token issuer.
- `cmd/notes-server` - the example server.

## Key design decisions

- **Token comes from the request, not the context.** For the streamable HTTP
  transport the SDK attaches the verified `auth.TokenInfo` to each request's
  "extra" data, not to the handler context (the context token is only set at
  session creation). The middleware reads `req.GetExtra().TokenInfo` and falls
  back to the context, so it stays correct across calls in one session.
- **A scope denial is a tool result, not a protocol error.** `toolscope` returns
  a `CallToolResult` with `IsError` set and a message naming the missing scope.
  That is what MCP clients render inline and what an LLM agent can react to;
  a JSON-RPC protocol error would be surfaced as a hard transport failure
  instead. The choice is documented here so callers know what to expect.
- **Audit is the outermost middleware.** It installs a small per-call state that
  the scope enforcer marks on a denial, which lets the log distinguish `denied`
  from an ordinary tool `error` even though both reach the client as a result.
- **The rate limit runs inside the bearer gate and keys on the verified
  subject.** Keying on IP or a client-supplied header lets a caller dodge the
  limit or poison someone else's bucket; the verified `sub` claim does neither.
  A request that reaches the limiter without a subject fails closed (500),
  because that is server miswiring, not client behavior. The limiter is
  in-process: behind N replicas the effective rate is N times the configured
  rate.
- **A JWKS outage is not an invalid token.** If the verifier cannot refresh the
  key set to resolve a token's key id, the error deliberately does not unwrap
  to `auth.ErrInvalidToken`, so the client sees a retryable 500 rather than a
  401 telling it to throw away a possibly valid token and re-authenticate.
- **Bodies are capped before token work.** Rate limiting bounds request count,
  not size; without a cap one authenticated caller could buffer arbitrarily
  large JSON-RPC bodies server-side. Oversized declared lengths get 413 before
  signature verification; chunked bodies are capped at read time.
- **JWKS parsing uses only the standard library.** RSA and EC keys are rebuilt
  from JWK JSON with `crypto/rsa`, `crypto/ecdsa`, and `math/big`; no extra
  dependency. An unknown key id triggers at most one rate-limited refresh.
- **`Handler` takes a context.** It performs the JWKS fetch (and RFC 8414
  discovery, if `JWKSURL` is empty) at startup and fails fast, so a misconfigured
  server does not start serving.

## Security notes

- **Audience validation matters.** A resource server that accepts any valid token
  can be used as a confused deputy: a token minted for service A is replayed
  against service B. `jwtverify` requires the token audience to contain this
  server's canonical resource URI (RFC 8707), so a token minted for another
  resource is rejected. The `devissuer` test proves this.
- **No token passthrough.** This server verifies tokens for itself and never
  forwards a caller's token to an upstream service.
- **The dev issuer is for local development only.** It performs no client
  authentication and accepts any `client_id`. It prints that warning on startup
  and must never be exposed to a network.

## Limitations

- JWT access tokens only; no token introspection (RFC 7662).
- Scope matching is exact string equality - no wildcards or hierarchies.
- `tools/list` filtering does not account for pagination cursors; it is meant for
  small tool sets.
- Not an authorization server: no authorization endpoint, no token endpoint
  (outside the dev issuer), no refresh handling.

## Development

```
make test    # go test -race ./...
make lint    # golangci-lint run
make vet     # go vet ./...
make build   # build both binaries into ./bin
```

## License

MIT. See [LICENSE](LICENSE).
