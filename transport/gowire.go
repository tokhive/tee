package transport

import (
	"bytes"
	"fmt"
	"net/textproto"
	"sort"
	"strings"

	"github.com/tokhive/tee/tee"
)

// Google's APIs are reached by Go clients: the Antigravity CLI the market
// sends Google subscription requests as is one, and so are Bee and the Go SDK.
// A request to a Google host is therefore written the way Go's net/http writes
// it, so that it reads like the client it claims to be rather than like a
// hand-built one. Every other host keeps the plain head of buildRequestHead.
//
// net/http's head, which a capture of the Antigravity CLI confirms byte for
// byte, is:
//
//	POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1
//	Host: daily-cloudcode-pa.googleapis.com
//	User-Agent: antigravity/cli/1.5.24 (...)
//	Content-Length: 1045
//	Authorization: Bearer ...
//	Content-Type: application/json
//	Accept-Encoding: gzip
//
// Host, then User-Agent, then Content-Length, then every other header in
// canonical form sorted by name, then the Accept-Encoding the transport adds
// itself. No Connection header: keep-alive is HTTP/1.1's default and Go does
// not say it. Because Go asked for gzip, Go also takes the gzip answer apart
// before its caller sees it, and so does the exchange here (see decodedBody).

// googleAPIDomain is the suffix of every Google API host the policy admits:
// cloudcode-pa, daily-cloudcode-pa, generativelanguage and the Vertex hosts.
const googleAPIDomain = ".googleapis.com"

// goDefaultUserAgent is what net/http sends when the caller set no User-Agent.
const goDefaultUserAgent = "Go-http-client/1.1"

// writesLikeGo reports whether a request to host is written the way Go's
// net/http writes it. host may carry a port.
func writesLikeGo(host string) bool {
	return strings.HasSuffix(hostName(host), googleAPIDomain)
}

// buildGoRequestHead renders a request's line and headers the way Go's
// net/http does (see the comment above), up to and including the blank line.
func buildGoRequestHead(req tee.Request) []byte {
	var buf bytes.Buffer

	target := req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", req.Method, target)
	// The job names the port the TEE dials; a client that calls
	// https://host/ names none, and Go writes the URL's host as it stands.
	fmt.Fprintf(&buf, "Host: %s\r\n", strings.TrimSuffix(req.Host, ":443"))

	type header struct{ canonical, name, value string }
	headers := make([]header, 0, len(req.Headers))
	userAgent := goDefaultUserAgent
	for name, value := range req.Headers {
		// Framing and connection headers belong to this exchange, not to the
		// caller's spec; the same boundary as buildRequestHead.
		if reservedRequestHeader(name) {
			continue
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if canonical == "User-Agent" {
			userAgent = value
			continue
		}
		headers = append(headers, header{canonical, name, value})
	}
	// net/http sorts by the canonical name. Two names that only differ in case
	// cannot both be set on a Go request; ordering by the original name too
	// keeps such a job's head deterministic all the same.
	sort.Slice(headers, func(i, j int) bool {
		if headers[i].canonical != headers[j].canonical {
			return headers[i].canonical < headers[j].canonical
		}
		return headers[i].name < headers[j].name
	})

	// An empty User-Agent is how a Go caller asks for none at all.
	if userAgent != "" {
		fmt.Fprintf(&buf, "User-Agent: %s\r\n", userAgent)
	}
	if goSendsContentLength(req.Method, len(req.Body)) {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(req.Body))
	}
	for _, h := range headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", h.canonical, h.value)
	}
	if accepted := acceptedEncodings(req); accepted != "" {
		fmt.Fprintf(&buf, "Accept-Encoding: %s\r\n", accepted)
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

// goSendsContentLength mirrors net/http's rule: a body always gets a
// Content-Length, and a request without one gets Content-Length: 0 only on the
// methods servers expect a body on (POST, PUT, PATCH).
func goSendsContentLength(method string, bodyLen int) bool {
	if bodyLen > 0 {
		return true
	}
	return method == "POST" || method == "PUT" || method == "PATCH"
}
