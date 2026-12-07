package transport

import (
	"compress/gzip"
	"io"
	"net"
	"net/textproto"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/tokhive/tee/tee"
)

// A request is written the way the client the market speaks as writes it, so
// that it reads like that client rather than like a hand-built one:
//
//   - Google hosts: Go's net/http, the Antigravity CLI (buildGoRequestHead).
//   - chatgpt.com: Codex, which sends through Rust's reqwest
//     (buildCodexRequestHead).
//   - Everything else: the plain head of buildRequestHead.
//
// Both clients ask for compressed answers on their own and decode them before
// their caller sees a byte, so the exchange does too (see decodedBody): the
// caller, the response cap and the receipt's stream digest all see the body
// the client would have seen.

// hostName is host without its port, in lower case.
func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

// acceptedEncodings is the Accept-Encoding value the client written for req
// adds on its own, empty when it adds none: gzip from Go's net/http, zstd and
// gzip from Codex. Neither adds one on a HEAD, or when the caller set
// Accept-Encoding or Range (the policy admits neither today). The exchange
// decodes only an answer in one of these codings.
func acceptedEncodings(req tee.Request) string {
	var accepted string
	switch {
	case writesLikeGo(req.Host):
		accepted = "gzip"
	case writesLikeCodex(req.Host):
		accepted = "zstd,gzip"
	default:
		return ""
	}
	if req.Method == "HEAD" {
		return ""
	}
	for name := range req.Headers {
		switch textproto.CanonicalMIMEHeaderKey(name) {
		case "Accept-Encoding", "Range":
			return ""
		}
	}
	return accepted
}

// decodedBody returns body decoded from encoding when the head written for req
// asked for that coding, and ok false otherwise (the body then passes through
// as it came).
func decodedBody(req tee.Request, encoding string, body io.ReadCloser) (io.ReadCloser, bool) {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	if encoding == "" {
		return body, false
	}
	for _, accepted := range strings.Split(acceptedEncodings(req), ",") {
		if accepted != encoding {
			continue
		}
		switch encoding {
		case "gzip":
			return &lazyDecoder{body: body, open: func(r io.Reader) (io.Reader, func(), error) {
				zr, err := gzip.NewReader(r)
				return zr, nil, err
			}}, true
		case "zstd":
			return &lazyDecoder{body: body, open: openZstd}, true
		}
	}
	return body, false
}

// zstdMaxMemory bounds what one zstd stream may make the decoder hold. A server
// picks the window; without a bound a hostile or broken one could ask for
// gigabytes inside the enclave. Codex's own decoder stops at a 128 MiB window;
// real answers use a few MiB at most.
const zstdMaxMemory = 64 << 20

func openZstd(r io.Reader) (io.Reader, func(), error) {
	zr, err := zstd.NewReader(r,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(zstdMaxMemory),
	)
	if err != nil {
		return nil, nil, err
	}
	return zr, zr.Close, nil
}

// lazyDecoder decodes a response body as it is read. The decoder is opened on
// the first read, so an empty body (a 204, a HEAD) ends cleanly instead of
// failing to find a header. Reading it to the end reads the framed body to the
// end, so a connection that served a compressed answer can still be pooled.
type lazyDecoder struct {
	body    io.ReadCloser
	open    func(io.Reader) (io.Reader, func(), error)
	decoder io.Reader
	release func()
	err     error
}

func (d *lazyDecoder) Read(p []byte) (int, error) {
	if d.decoder == nil {
		if d.err == nil {
			d.decoder, d.release, d.err = d.open(d.body)
		}
		if d.err != nil {
			return 0, d.err
		}
	}
	return d.decoder.Read(p)
}

func (d *lazyDecoder) Close() error {
	if d.release != nil {
		d.release()
	}
	return d.body.Close()
}
