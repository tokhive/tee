package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/tokhive/tee/tee"
)

// The head a capture of Codex 0.174.0 sent over HTTPS (2026-12-07), with ids,
// the token and the body replaced and the cookie left out: the TEE has none.
func TestCodexRequestHeadMatchesTheCapture(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 88962)
	headers := map[string]string{
		// As a market sends them: a map, in no order.
		"user-agent":                             "codex_exec/0.174.0 (Mac OS 27.2.1; arm64) unknown (codex_exec; 0.174.0)",
		"thread-id":                              "t-1",
		"accept":                                 "text/event-stream",
		"x-codex-exclude":                        "tools,usage.attribution",
		"chatgpt-account-id":                     "acct",
		"x-codex-turn-metadata":                  `{"installation_id":"i"}`,
		"session-id":                             "t-1",
		"x-codex-beta-features":                  "remote_compaction_v2",
		"content-type":                           "application/json",
		"authorization":                          "Bearer token",
		"x-codex-window-id":                      "t-1:0",
		"originator":                             "codex_exec",
		"x-client-request-id":                    "t-1",
		"x-openai-internal-codex-responses-lite": "true",
		"x-codex-exclude-stream-fields":          "delta.sequence_number,reasoning.added.encrypted_content",
	}
	got := string(buildRequestHead(tee.Request{
		Method: "POST", Host: "chatgpt.com:443", Path: "/backend-api/codex/responses",
		Headers: headers, Body: body,
	}))
	want := "POST /backend-api/codex/responses HTTP/1.1\r\n" +
		"x-codex-exclude-stream-fields: delta.sequence_number,reasoning.added.encrypted_content\r\n" +
		"x-codex-exclude: tools,usage.attribution\r\n" +
		"x-codex-beta-features: remote_compaction_v2\r\n" +
		"x-codex-window-id: t-1:0\r\n" +
		"x-codex-turn-metadata: {\"installation_id\":\"i\"}\r\n" +
		"x-openai-internal-codex-responses-lite: true\r\n" +
		"x-client-request-id: t-1\r\n" +
		"session-id: t-1\r\n" +
		"thread-id: t-1\r\n" +
		"accept: text/event-stream\r\n" +
		"content-type: application/json\r\n" +
		"authorization: Bearer token\r\n" +
		"chatgpt-account-id: acct\r\n" +
		"originator: codex_exec\r\n" +
		"user-agent: codex_exec/0.174.0 (Mac OS 27.2.1; arm64) unknown (codex_exec; 0.174.0)\r\n" +
		"accept-encoding: zstd,gzip\r\n" +
		"host: chatgpt.com\r\n" +
		"content-length: 88962\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("head =\n%s\nwant\n%s", got, want)
	}
}

// What the built-in provider adds over HTTPS (version, the routing hint and
// a zstd body), the sub-agent headers and the installation id, read from
// codex-rs; and a header Codex never sends, placed after them all.
func TestCodexRequestHeadPlacesTheRest(t *testing.T) {
	got := string(buildRequestHead(tee.Request{
		Method: "POST", Host: "chatgpt.com:443", Path: "/backend-api/codex/responses",
		Headers: map[string]string{
			"Version": "0.174.0", "x-codex-routing-hint": "model=m", "user-agent": "ua",
			"x-codex-turn-state": "s", "x-codex-beta-features": "b", "x-openai-subagent": "review",
			"x-codex-parent-thread-id": "p", "x-codex-window-id": "w", "Authorization": "Bearer t",
			"x-codex-installation-id": "i", "x-openai-internal-codex-responses-lite": "true", "x-client-request-id": "r",
			"Content-Encoding": "zstd", "x-codex-exclude-stream-fields": "f", "x-extra": "e",
		},
		Body: []byte("{}"),
	}))
	want := "POST /backend-api/codex/responses HTTP/1.1\r\n" +
		"version: 0.174.0\r\n" +
		"x-codex-exclude-stream-fields: f\r\n" +
		"x-codex-beta-features: b\r\n" +
		"x-codex-turn-state: s\r\n" +
		"x-codex-window-id: w\r\n" +
		"x-codex-parent-thread-id: p\r\n" +
		"x-openai-subagent: review\r\n" +
		"x-openai-internal-codex-responses-lite: true\r\n" +
		"x-codex-routing-hint: model=m\r\n" +
		"x-codex-installation-id: i\r\n" +
		"x-client-request-id: r\r\n" +
		"authorization: Bearer t\r\n" +
		"user-agent: ua\r\n" +
		"content-encoding: zstd\r\n" +
		"x-extra: e\r\n" +
		"accept-encoding: zstd,gzip\r\n" +
		"host: chatgpt.com\r\n" +
		"content-length: 2\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("head =\n%s\nwant\n%s", got, want)
	}

	// The catalog fetch: a GET without a body goes without a length.
	get := string(buildRequestHead(tee.Request{
		Method: "GET", Host: "chatgpt.com:443", Path: "/backend-api/codex/models", Query: "client_version=0.174.0",
		Headers: map[string]string{"accept": "application/json", "user-agent": "ua"},
	}))
	if want := "GET /backend-api/codex/models?client_version=0.174.0 HTTP/1.1\r\naccept: application/json\r\nuser-agent: ua\r\naccept-encoding: zstd,gzip\r\nhost: chatgpt.com\r\n\r\n"; get != want {
		t.Fatalf("GET head =\n%s\nwant\n%s", get, want)
	}
}

func TestOnlyChatGPTIsWrittenLikeCodex(t *testing.T) {
	for host, want := range map[string]bool{
		"chatgpt.com:443":                 true,
		"CHATGPT.COM":                     true,
		"api.chatgpt.com:443":             false,
		"chatgpt.com.evil:443":            false,
		"api.openai.com:443":              false,
		"cloudcode-pa.googleapis.com:443": false,
	} {
		if got := writesLikeCodex(host); got != want {
			t.Errorf("writesLikeCodex(%q) = %v, want %v", host, got, want)
		}
	}
}

func zstdCompressed(t *testing.T, parts ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		zw.Write([]byte(part))
		zw.Flush()
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCodexCompressedAnswersAreDecodedAndTheConnectionKept(t *testing.T) {
	ch, server := pipeChannel(t)
	events := []string{"event: response.created\ndata: {}\n\n", "event: response.output_text.delta\ndata: {\"delta\":\"hi\"}\n\n", "event: response.completed\ndata: {}\n\n"}
	zsse := zstdCompressed(t, events...)
	gz := gzipped(t, `{"models":[]}`)
	br := []byte("\x0b\x02\x80hi\x03") // not asked for: passes as it came
	responses := [][]byte{
		append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: zstd\r\nTransfer-Encoding: chunked\r\n\r\n"), chunked(zsse, 5)...),
		append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gz))), gz...),
		append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: %d\r\n\r\n", len(br))), br...),
		[]byte("HTTP/1.1 204 No Content\r\nContent-Encoding: zstd\r\n\r\n"),
	}
	served := make(chan error, 1)
	go func() {
		r := bufio.NewReader(server)
		for _, response := range responses {
			if err := serveOne(server, r, response); err != nil {
				served <- err
				return
			}
		}
		served <- nil
	}()

	req := tee.Request{
		Method: "POST", Host: "chatgpt.com:443", Path: "/backend-api/codex/responses",
		Headers: map[string]string{"authorization": "Bearer t"}, Body: []byte(`{}`),
	}
	wants := []string{strings.Join(events, ""), `{"models":[]}`, string(br), ""}
	encodings := []string{"", "", "br", ""}
	for i, want := range wants {
		var got bytes.Buffer
		keep, status, err := ch.exchange(context.Background(), req, func(b []byte) error { got.Write(b); return nil }, 16, nil)
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if got.String() != want || !keep {
			t.Errorf("exchange %d: body %q keep %v, want %q kept", i, got.String(), keep, want)
		}
		if enc := http.Header(status.Headers).Get("Content-Encoding"); enc != encodings[i] {
			t.Errorf("exchange %d: Content-Encoding %q, want %q", i, enc, encodings[i])
		}
	}
	if err := <-served; err != nil {
		t.Fatalf("provider: %v", err)
	}
}

func TestCodexCorruptZstdAnswerFailsTheBody(t *testing.T) {
	ch, server := pipeChannel(t)
	junk := []byte("definitely not zstd")
	go serveOne(server, bufio.NewReader(server), append([]byte(fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: %d\r\n\r\n", len(junk))), junk...))

	req := tee.Request{Method: "POST", Host: "chatgpt.com:443", Path: "/backend-api/codex/responses", Body: []byte(`{}`)}
	keep, _, err := ch.exchange(context.Background(), req, func([]byte) error { return nil }, 16, nil)
	var stage *tee.StageError
	if err == nil || !errors.As(err, &stage) || stage.Stage != tee.StageBody || keep {
		t.Fatalf("keep %v, err %v; want a body-stage failure and the connection dropped", keep, err)
	}
}
