package transport

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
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
// before its caller sees it, and so does the exchange here (see gzipBody).

// googleAPIDomain is the suffix of every Google API host the policy admits:
// cloudcode-pa, daily-cloudcode-pa, generativelanguage and the Vertex hosts.
const googleAPIDomain = ".googleapis.com"

// goDefaultUserAgent is what net/http sends when the caller set no User-Agent.
const goDefaultUserAgent = "Go-http-client/1.1"

// writesLikeGo reports whether a request to host is written the way Go's
// net/http writes it. host may carry a port.
func writesLikeGo(host string) bool {
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	return strings.HasSuffix(strings.ToLower(name), googleAPIDomain)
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
	if requestedGzip(req) {
		buf.WriteString("Accept-Encoding: gzip\r\n")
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

// requestedGzip reports whether the head written for req carries the
// Accept-Encoding: gzip that net/http adds on its own: on a request to a Google
// host, unless the method is HEAD or the caller set Accept-Encoding or Range.
// It is also the only case in which the exchange takes a gzip answer apart.
func requestedGzip(req tee.Request) bool {
	if !writesLikeGo(req.Host) || req.Method == "HEAD" {
		return false
	}
	for name := range req.Headers {
		switch textproto.CanonicalMIMEHeaderKey(name) {
		case "Accept-Encoding", "Range":
			return false
		}
	}
	return true
}

// gzipBody decodes a gzip response body as it is read, the way net/http's
// transport does for a request it asked gzip for. The decoder is opened on the
// first read, so an empty body (a 204, a HEAD) ends cleanly instead of failing
// to find a gzip header. Reading it to the end reads the framed body to the
// end, so a connection that served a gzip answer can still be pooled.
type gzipBody struct {
	body io.ReadCloser
	zr   *gzip.Reader
	err  error
}

func (g *gzipBody) Read(p []byte) (int, error) {
	if g.zr == nil {
		if g.err == nil {
			g.zr, g.err = gzip.NewReader(g.body)
		}
		if g.err != nil {
			return 0, g.err
		}
	}
	return g.zr.Read(p)
}

func (g *gzipBody) Close() error { return g.body.Close() }
