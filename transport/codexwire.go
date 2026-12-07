package transport

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/tokhive/tee/tee"
)

// chatgpt.com is reached by Codex, which sends through Rust's reqwest. A
// capture of Codex 0.174.0 over HTTPS (2026-12-07) shows its head:
//
//	POST /backend-api/codex/responses HTTP/1.1
//	x-codex-exclude-stream-fields: ...
//	x-codex-exclude: ...
//	x-codex-beta-features: ...
//	x-codex-turn-state: ...                       (when Codex has one)
//	x-codex-window-id: ...
//	x-codex-turn-metadata: ...
//	x-openai-internal-codex-responses-lite: true
//	x-client-request-id: ...
//	session-id: ...
//	thread-id: ...
//	accept: text/event-stream
//	content-type: application/json
//	authorization: Bearer ...
//	chatgpt-account-id: ...
//	originator: ...
//	user-agent: ...
//	accept-encoding: zstd,gzip
//	cookie: ...
//	host: chatgpt.com
//	content-length: 88962
//
// Every name in lower case, the headers in the order Codex inserts them, then
// what reqwest adds itself: accept-encoding, the cookie, host and
// content-length. No connection header. The TEE has no cookie to send, so that
// line is the one it leaves out.

// codexHeaderOrder is the order Codex 0.174.0 inserts its request headers in
// (codex-rs core/src/client.rs build_responses_headers, then
// responses_metadata.rs compatibility_headers, then codex-api
// endpoint/responses.rs, then the auth and client headers), as the capture
// shows it. x-codex-parent-thread-id and x-openai-subagent come from the
// source alone: the capture has no sub-agent. So does x-codex-installation-id,
// which Codex after 0.174.0 (0.175.0-alpha.10 on) adds to the extra headers
// right after them, when it attaches the token itself.
var codexHeaderOrder = []string{
	"x-codex-exclude-stream-fields",
	"x-codex-exclude",
	"x-codex-beta-features",
	"x-codex-turn-state",
	"x-codex-window-id",
	"x-codex-turn-metadata",
	"x-codex-parent-thread-id",
	"x-openai-subagent",
	"x-openai-internal-codex-responses-lite",
	"x-codex-installation-id",
	"x-client-request-id",
	"session-id",
	"thread-id",
	"accept",
	"content-type",
	"authorization",
	"chatgpt-account-id",
	"originator",
	"user-agent",
}

// codexHeaderRank is each known header's place in codexHeaderOrder.
var codexHeaderRank = func() map[string]int {
	rank := make(map[string]int, len(codexHeaderOrder))
	for i, name := range codexHeaderOrder {
		rank[name] = i
	}
	return rank
}()

// codexHost is the host Codex's subscription endpoint lives on.
const codexHost = "chatgpt.com"

// writesLikeCodex reports whether a request to host is written the way Codex
// writes it. host may carry a port.
func writesLikeCodex(host string) bool {
	return hostName(host) == codexHost
}

// buildCodexRequestHead renders a request's line and headers the way Codex
// does (see the comment above), up to and including the blank line. A header
// Codex does not send over HTTPS (Hive still adds version and
// x-codex-routing-hint) goes after user-agent, sorted by name, so the head is
// the same for the same request every time.
func buildCodexRequestHead(req tee.Request) []byte {
	var buf bytes.Buffer

	target := req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", req.Method, target)

	type header struct{ name, value string }
	headers := make([]header, 0, len(req.Headers))
	for name, value := range req.Headers {
		headers = append(headers, header{strings.ToLower(name), value})
	}
	sort.Slice(headers, func(i, j int) bool {
		ri, iKnown := codexHeaderRank[headers[i].name]
		rj, jKnown := codexHeaderRank[headers[j].name]
		switch {
		case iKnown && jKnown:
			return ri < rj
		case iKnown != jKnown:
			return iKnown
		}
		return headers[i].name < headers[j].name
	})
	for _, h := range headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", h.name, h.value)
	}
	if accepted := acceptedEncodings(req); accepted != "" {
		fmt.Fprintf(&buf, "accept-encoding: %s\r\n", accepted)
	}
	fmt.Fprintf(&buf, "host: %s\r\n", strings.TrimSuffix(req.Host, ":443"))
	// reqwest sends a length for every body it has; the requests the market
	// sends without one are GETs, which go without, as reqwest's do.
	if goSendsContentLength(req.Method, len(req.Body)) {
		fmt.Fprintf(&buf, "content-length: %d\r\n", len(req.Body))
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}
