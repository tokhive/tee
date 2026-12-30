package transport

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/tokhive/tee/tee"
)

// The head a capture of the Antigravity CLI (agy 1.5.24) sent to Google, with
// the token and body replaced.
func TestGoogleRequestHeadMatchesTheAntigravityCLI(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 1045)
	got := string(buildRequestHead(tee.Request{
		Method: "POST",
		Host:   "daily-cloudcode-pa.googleapis.com:443",
		Path:   "/v1internal:streamGenerateContent",
		Query:  "alt=sse",
		Headers: map[string]string{
			"content-type":  "application/json",
			"user-agent":    "antigravity/cli/1.5.24 (aidev_client; os_type=darwin; arch=arm64; cl=1035940972; auth_method=consumer)",
			"authorization": "Bearer ya29.token",
		},
		Body: body,
	}))
	want := "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\n" +
		"Host: daily-cloudcode-pa.googleapis.com\r\n" +
		"User-Agent: antigravity/cli/1.5.24 (aidev_client; os_type=darwin; arch=arm64; cl=1035940972; auth_method=consumer)\r\n" +
		"Content-Length: 1045\r\n" +
		"Authorization: Bearer ya29.token\r\n" +
		"Content-Type: application/json\r\n" +
		"Accept-Encoding: gzip\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("head =\n%s\nwant\n%s", got, want)
	}
}

// Every Google head is the one net/http itself writes for the same request:
// each case is sent through a real http.Transport and the bytes compared.
func TestGoogleRequestHeadIsWhatNetHTTPWrites(t *testing.T) {
	cases := map[string]struct {
		method  string
		host    string
		headers map[string]string
		body    string
	}{
		"generate": {"POST", "cloudcode-pa.googleapis.com:443", map[string]string{
			"authorization": "Bearer t", "content-type": "application/json", "user-agent": "antigravity/cli/1.5.24",
		}, `{"request":{}}`},
		"API key, many headers": {"POST", "us-central1-aiplatform.googleapis.com:443", map[string]string{
			"x-goog-api-key": "k", "content-type": "application/json", "accept": "*/*",
			"x-goog-api-client": "genai-go/1.0", "user-agent": "google-genai-sdk/1.0",
		}, `{}`},
		"no user agent":    {"POST", "generativelanguage.googleapis.com:443", map[string]string{"x-goog-api-key": "k"}, `{}`},
		"empty user agent": {"POST", "generativelanguage.googleapis.com:443", map[string]string{"user-agent": "", "x-goog-api-key": "k"}, `{}`},
		"GET":              {"GET", "daily-cloudcode-pa.googleapis.com:443", map[string]string{"authorization": "Bearer t", "user-agent": "a"}, ""},
		"empty POST":       {"POST", "daily-cloudcode-pa.googleapis.com:443", map[string]string{"authorization": "Bearer t"}, ""},
		"empty DELETE":     {"DELETE", "daily-cloudcode-pa.googleapis.com:443", map[string]string{"authorization": "Bearer t"}, ""},
		"HEAD":             {"HEAD", "daily-cloudcode-pa.googleapis.com:443", map[string]string{"authorization": "Bearer t"}, ""},
		"caller encoding": {"POST", "daily-cloudcode-pa.googleapis.com:443", map[string]string{
			"accept-encoding": "identity", "content-type": "application/json",
		}, `{}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := tee.Request{
				Method: tc.method, Host: tc.host, Path: "/v1internal:generateContent", Query: "alt=sse",
				Headers: tc.headers, Body: []byte(tc.body),
			}
			want := netHTTPHead(t, req)
			if got := string(buildRequestHead(req)); got != want {
				t.Fatalf("head =\n%s\nnet/http wrote\n%s", got, want)
			}
		})
	}
}

// netHTTPHead sends req through a fresh http.Transport to a listener that
// records the raw head, and returns that head.
func netHTTPHead(t *testing.T, req tee.Request) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	heads := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			heads <- ""
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var head strings.Builder
		for {
			line, err := br.ReadString('\n')
			head.WriteString(line)
			if err != nil || line == "\r\n" {
				break
			}
		}
		heads <- head.String()
		fmt.Fprint(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	}()

	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	hreq, err := http.NewRequest(req.Method, "http://"+ln.Addr().String()+req.Path+"?"+req.Query, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	hreq.Host = strings.TrimSuffix(req.Host, ":443")
	for name, value := range req.Headers {
		hreq.Header.Set(name, value)
	}
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(hreq)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()
	return <-heads
}

func TestOnlyGoogleHostsAreWrittenLikeGo(t *testing.T) {
	for host, want := range map[string]bool{
		"cloudcode-pa.googleapis.com:443":       true,
		"DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM:443": true,
		"us-east5-aiplatform.googleapis.com":    true,
		"generativelanguage.googleapis.com:443": true,
		"api.anthropic.com:443":                 false,
		"chatgpt.com:443":                       false,
		"googleapis.com.example.com:443":        false,
		"evil-googleapis.com:443":               false,
		"127.0.0.1:8080":                        false,
	} {
		if got := writesLikeGo(host); got != want {
			t.Errorf("writesLikeGo(%q) = %v, want %v", host, got, want)
		}
	}

	head := string(buildRequestHead(tee.Request{
		Method: "POST", Host: "api.anthropic.com:443", Path: "/v1/messages",
		Headers: map[string]string{"x-api-key": "k"}, Body: []byte("{}"),
	}))
	if !strings.Contains(head, "Connection: keep-alive\r\n") || strings.Contains(head, "Accept-Encoding") {
		t.Errorf("a non-Google head changed:\n%s", head)
	}
}

// pipeChannel returns a channel over one end of an in-memory pipe and the
// other end for a fake provider.
func pipeChannel(t *testing.T) (*channel, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	return &channel{conn: client, br: bufio.NewReader(client)}, server
}

// serveOne reads one request head (and its Content-Length body) off conn,
// then writes response.
func serveOne(conn net.Conn, br *bufio.Reader, response []byte) error {
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		return err
	}
	_, err = conn.Write(response)
	return err
}

func gzipped(t *testing.T, parts ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, part := range parts {
		zw.Write([]byte(part))
		zw.Flush()
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	return buf.Bytes()
}

// chunked frames body as an HTTP/1.1 chunked body in pieces of size n.
func chunked(body []byte, n int) []byte {
	var buf bytes.Buffer
	for len(body) > 0 {
		k := min(n, len(body))
		fmt.Fprintf(&buf, "%x\r\n", k)
		buf.Write(body[:k])
		buf.WriteString("\r\n")
		body = body[k:]
	}
	buf.WriteString("0\r\n\r\n")
	return buf.Bytes()
}

func TestGoogleGzipAnswerIsDecodedAndTheConnectionKept(t *testing.T) {
	ch, server := pipeChannel(t)
	events := []string{"data: {\"a\":1}\n\n", "data: {\"b\":2}\n\n", "data: [DONE]\n\n"}
	sse := gzipped(t, events...)
	responses := [][]byte{
		append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"), chunked(sse, 7)...),
		append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzipped(t, `{"ok":true}`)))), gzipped(t, `{"ok":true}`)...),
	}
	served := make(chan error, 1)
	go func() {
		br := bufio.NewReader(server)
		for _, response := range responses {
			if err := serveOne(server, br, response); err != nil {
				served <- err
				return
			}
		}
		served <- nil
	}()

	req := tee.Request{
		Method: "POST", Host: "daily-cloudcode-pa.googleapis.com:443", Path: "/v1internal:streamGenerateContent", Query: "alt=sse",
		Headers: map[string]string{"authorization": "Bearer t", "content-type": "application/json"}, Body: []byte(`{}`),
	}
	wants := []string{strings.Join(events, ""), `{"ok":true}`}
	for i, want := range wants {
		var got bytes.Buffer
		keep, status, err := ch.exchange(context.Background(), req, func(b []byte) error { got.Write(b); return nil }, 16, nil)
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if got.String() != want {
			t.Errorf("exchange %d body = %q, want %q", i, got.String(), want)
		}
		if !keep {
			t.Errorf("exchange %d: connection not kept after a gzip answer", i)
		}
		if enc := http.Header(status.Headers).Get("Content-Encoding"); enc != "" {
			t.Errorf("exchange %d: Content-Encoding %q still reported for a decoded body", i, enc)
		}
	}
	if err := <-served; err != nil {
		t.Fatalf("provider: %v", err)
	}
}

func TestGoogleEmptyGzipAnswerEndsCleanly(t *testing.T) {
	ch, server := pipeChannel(t)
	go serveOne(server, bufio.NewReader(server), []byte("HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n"))

	req := tee.Request{Method: "POST", Host: "cloudcode-pa.googleapis.com:443", Path: "/v1internal:x", Body: []byte(`{}`)}
	keep, status, err := ch.exchange(context.Background(), req, func([]byte) error {
		t.Error("an empty answer produced a chunk")
		return nil
	}, 16, nil)
	if err != nil || status.StatusCode != 204 || !keep {
		t.Fatalf("exchange = keep %v, status %d, err %v; want a kept 204", keep, status.StatusCode, err)
	}
}

func TestGoogleCorruptGzipAnswerFailsTheBody(t *testing.T) {
	ch, server := pipeChannel(t)
	junk := []byte("not gzip at all")
	go serveOne(server, bufio.NewReader(server), append([]byte(fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(junk))), junk...))

	req := tee.Request{Method: "POST", Host: "cloudcode-pa.googleapis.com:443", Path: "/v1internal:x", Body: []byte(`{}`)}
	keep, status, err := ch.exchange(context.Background(), req, func([]byte) error { return nil }, 16, nil)
	var stage *tee.StageError
	if err == nil || !errors.As(err, &stage) || stage.Stage != tee.StageBody {
		t.Fatalf("err = %v, want a body-stage failure", err)
	}
	if keep || status.StatusCode != 200 {
		t.Errorf("keep %v, status %d; want the 200 reported and the connection dropped", keep, status.StatusCode)
	}
}
