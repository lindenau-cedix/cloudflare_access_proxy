package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testClientID = "test-client-id.access"
	testSecret   = "test-client-secret"
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// echo is what the origin reports about a request it received.
type echo struct {
	Method string      `json:"method"`
	Path   string      `json:"path"`
	Query  string      `json:"query"`
	Host   string      `json:"host"`
	Header http.Header `json:"header"`
	Body   string      `json:"body"`
}

// origin stands in for the service behind Access.
type origin struct {
	*httptest.Server
	hits        atomic.Int64
	upgrades    atomic.Int64
	sseStarted  chan struct{}
	sseFinished chan struct{}
}

func bigPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func newOrigin(t *testing.T) *origin {
	t.Helper()
	o := &origin{sseStarted: make(chan struct{}), sseFinished: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(echo{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.RawQuery,
			Host:   r.Host,
			Header: r.Header.Clone(),
			Body:   string(body),
		})
	})
	mux.HandleFunc("/api/redirect", func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		http.Redirect(w, r, "/api/echo", http.StatusFound)
	})
	mux.HandleFunc("/api/altsvc", func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.Header().Set("X-Kept", "yes")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/api/big", func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bigPayload(1 << 20))
	})
	mux.HandleFunc("/api/sse", func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		close(o.sseStarted)
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "data: event-%d\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(60 * time.Millisecond)
		}
		close(o.sseFinished)
	})
	mux.HandleFunc("/api/ws", func(w http.ResponseWriter, r *http.Request) {
		o.upgrades.Add(1)
		wsEcho(w, r)
	})
	o.Server = httptest.NewServer(mux)
	t.Cleanup(o.Close)
	return o
}

// wsEcho completes a WebSocket handshake by hand and echoes raw bytes, which
// is enough to prove the proxy tunnels an upgrade without touching it.
func wsEcho(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(key + wsGUID))
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	brw.Flush()
	io.Copy(conn, brw.Reader)
}

// mockEdge stands in for Cloudflare Access in front of the origin: it answers
// like an identity policy, like a rejected service token, or it forwards.
type mockEdge struct {
	*httptest.Server
	seen atomic.Pointer[http.Header]
}

func newEdge(t *testing.T, o *origin, policy string) *mockEdge {
	t.Helper()
	e := &mockEdge{}
	originAddr := o.Listener.Addr().String()
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Clone()
		e.seen.Store(&h)
		if policy != "service-auth" {
			http.Redirect(w, r, "https://team.cloudflareaccess.com/cdn-cgi/access/login/"+r.Host+"?kid=mock",
				http.StatusFound)
			return
		}
		ids := r.Header.Values(clientIDHeader)
		secrets := r.Header.Values(secretHeader)
		if len(ids) != 1 || len(secrets) != 1 || ids[0] != testClientID || secrets[0] != testSecret {
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.Header().Set("Cf-Ray", "mockray-reject")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, "<html><body>Cloudflare Access: invalid service token</body></html>")
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			relayUpgrade(w, r, originAddr)
			return
		}
		out := r.Clone(r.Context())
		out.URL.Scheme, out.URL.Host = "http", originAddr
		out.RequestURI = ""
		out.Header.Set("Cf-Access-Jwt-Assertion", "mock.jwt")
		resp, err := http.DefaultTransport.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Cf-Ray", "mockray-pass")
		w.WriteHeader(resp.StatusCode)
		copyFlushing(w, resp.Body)
	}))
	t.Cleanup(e.Close)
	return e
}

func (e *mockEdge) lastSeen() http.Header {
	if h := e.seen.Load(); h != nil {
		return *h
	}
	return nil
}

func relayUpgrade(w http.ResponseWriter, r *http.Request, originAddr string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	upstream, err := net.Dial("tcp", originAddr)
	if err != nil {
		return
	}
	defer upstream.Close()
	r.Header.Set("Cf-Access-Jwt-Assertion", "mock.jwt")
	if err := r.Write(upstream); err != nil {
		return
	}
	go io.Copy(upstream, brw.Reader)
	io.Copy(client, upstream)
}

func copyFlushing(dst http.ResponseWriter, src io.Reader) {
	buf := make([]byte, 32<<10)
	rc := http.NewResponseController(dst)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			dst.Write(buf[:n])
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := parseUpstream(raw)
	if err != nil {
		t.Fatalf("parseUpstream(%q): %v", raw, err)
	}
	return u
}

func newProxy(t *testing.T, upstream, id, secret string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(newHandler(route{upstream: mustParse(t, upstream), clientID: id, secret: secret}, settings{}))
	t.Cleanup(srv.Close)
	return srv
}

func testClient() *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func do(t *testing.T, method, url string, body io.Reader, hdr http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, vv := range hdr {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	resp, err := testClient().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func decodeEcho(t *testing.T, resp *http.Response) echo {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, b)
	}
	var got echo
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode echo: %v", err)
	}
	return got
}

// A local caller sends no credentials and still reaches the origin, with the
// service token attached and Host rewritten to the upstream host.
func TestProxiesWithoutClientCredentials(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/echo?q=1", nil, http.Header{"X-Custom": {"kept"}})
	got := decodeEcho(t, resp)

	if got.Method != http.MethodGet || got.Path != "/api/echo" || got.Query != "q=1" {
		t.Errorf("origin saw %s %s?%s, want GET /api/echo?q=1", got.Method, got.Path, got.Query)
	}
	if want := strings.TrimPrefix(e.URL, "http://"); got.Host != want {
		t.Errorf("Host = %q, want upstream host %q", got.Host, want)
	}
	if v := got.Header.Values(clientIDHeader); len(v) != 1 || v[0] != testClientID {
		t.Errorf("%s = %v, want [%s]", clientIDHeader, v, testClientID)
	}
	if v := got.Header.Values(secretHeader); len(v) != 1 || v[0] != testSecret {
		t.Errorf("%s = %v, want [%s]", secretHeader, v, testSecret)
	}
	if v := got.Header.Get("Cf-Access-Jwt-Assertion"); v != "mock.jwt" {
		t.Errorf("assertion added by the edge = %q, want mock.jwt", v)
	}
	if v := got.Header.Get("X-Custom"); v != "kept" {
		t.Errorf("X-Custom = %q, want kept", v)
	}
}

// Headers a local caller made up cannot override the token or forge identity.
func TestStripsClientSuppliedAccessHeaders(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, http.Header{
		clientIDHeader:                       {"attacker-id"},
		secretHeader:                         {"attacker-secret"},
		"Cf-Access-Jwt-Assertion":            {"forged.jwt"},
		"Cf-Access-Authenticated-User-Email": {"attacker@example.com"},
		"Cookie":                             {"CF_Authorization=forged; other=keep"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	seen := e.lastSeen()
	if v := seen.Values(clientIDHeader); len(v) != 1 || v[0] != testClientID {
		t.Errorf("edge saw %s = %v, want only [%s]", clientIDHeader, v, testClientID)
	}
	if v := seen.Values(secretHeader); len(v) != 1 || v[0] != testSecret {
		t.Errorf("edge saw %s = %v, want only [%s]", secretHeader, v, testSecret)
	}
	if v := seen.Values("Cf-Access-Jwt-Assertion"); len(v) != 0 {
		t.Errorf("edge saw a forged assertion: %v", v)
	}
	if v := seen.Values("Cf-Access-Authenticated-User-Email"); len(v) != 0 {
		t.Errorf("edge saw a forged identity: %v", v)
	}
	if v := seen.Values("Cookie"); len(v) != 1 || v[0] != "other=keep" {
		t.Errorf("edge saw Cookie = %v, want [other=keep]", v)
	}
}

func TestStripsClientSuppliedForwardedHeaders(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, http.Header{
		"X-Forwarded-For":   {"203.0.113.9"},
		"X-Forwarded-Host":  {"evil.example"},
		"X-Forwarded-Proto": {"https"},
		"Forwarded":         {"for=203.0.113.9"},
	})
	resp.Body.Close()

	for _, name := range forwardedHeaders {
		if v := e.lastSeen().Values(name); len(v) != 0 {
			t.Errorf("edge saw %s = %v, want none", name, v)
		}
	}
}

// A wrong token is refused at the edge; the answer reaches the caller as-is
// and the origin never sees the request.
func TestRejectedTokenIsPassedThrough(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, "wrong-secret")

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, nil)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(string(body), "Cloudflare Access") {
		t.Errorf("body = %q, want the edge's error page", body)
	}
	if n := o.hits.Load(); n != 0 {
		t.Errorf("origin was hit %d times, want 0", n)
	}
}

// An application whose policy is not Service Auth answers with a redirect to
// the login page. The proxy must hand that back, not follow it.
func TestLoginRedirectIsNotFollowed(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "identity")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, nil)
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "cloudflareaccess.com") {
		t.Errorf("Location = %q, want the Access login page", loc)
	}
	if n := o.hits.Load(); n != 0 {
		t.Errorf("origin was hit %d times, want 0", n)
	}
}

func TestOriginRedirectIsPassedThrough(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/redirect", nil, nil)
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/api/echo" {
		t.Errorf("Location = %q, want /api/echo", loc)
	}
}

// The edge's alternative-service hint would send a local caller straight to
// the edge, which it cannot reach without the token.
func TestDropsAltSvcFromResponses(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/altsvc", nil, nil)
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if v := resp.Header.Get("Alt-Svc"); v != "" {
		t.Errorf("Alt-Svc = %q, want it removed", v)
	}
	if v := resp.Header.Get("X-Kept"); v != "yes" {
		t.Errorf("X-Kept = %q, want yes: other response headers must survive", v)
	}
}

func TestRequestBodyIsForwarded(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	payload := strings.Repeat("payload-", 10000)
	resp := do(t, http.MethodPost, p.URL+"/echo", strings.NewReader(payload),
		http.Header{"Content-Type": {"text/plain"}})
	got := decodeEcho(t, resp)
	if got.Method != http.MethodPost {
		t.Errorf("method = %s, want POST", got.Method)
	}
	if got.Body != payload {
		t.Errorf("body length = %d, want %d", len(got.Body), len(payload))
	}
}

func TestLargeResponseIsForwardedIntact(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/big", nil, nil)
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if want := bigPayload(1 << 20); !bytes.Equal(got, want) {
		t.Errorf("body differs from the origin's payload (%d bytes received, want %d)", len(got), len(want))
	}
}

// Events must reach the caller while the origin is still writing.
func TestServerSentEventsStream(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/sse", nil, nil)
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") {
				lines <- sc.Text()
			}
		}
	}()

	select {
	case first := <-lines:
		if first != "data: event-0" {
			t.Fatalf("first event = %q, want data: event-0", first)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event arrived")
	}
	select {
	case <-o.sseFinished:
		t.Error("the first event was only delivered after the origin had finished")
	default:
	}

	var rest []string
	for l := range lines {
		rest = append(rest, l)
	}
	if len(rest) != 2 || rest[0] != "data: event-1" || rest[1] != "data: event-2" {
		t.Errorf("remaining events = %v, want [data: event-1 data: event-2]", rest)
	}
}

func TestWebSocketUpgradeIsTunnelled(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	addr := strings.TrimPrefix(p.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", addr, key)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if want := base64.StdEncoding.EncodeToString(sum[:]); resp.Header.Get("Sec-WebSocket-Accept") != want {
		t.Errorf("Sec-WebSocket-Accept = %q, want %q", resp.Header.Get("Sec-WebSocket-Accept"), want)
	}

	msg := []byte("ping through the tunnel")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("echo = %q, want %q", got, msg)
	}
	if n := o.upgrades.Load(); n != 1 {
		t.Errorf("origin saw %d upgrades, want 1", n)
	}
	if v := e.lastSeen().Values(clientIDHeader); len(v) != 1 || v[0] != testClientID {
		t.Errorf("edge saw %s = %v on the upgrade request, want [%s]", clientIDHeader, v, testClientID)
	}
	// The upstream has to see the switch itself, or it answers the
	// handshake with an ordinary response and the tunnel never opens.
	seen := e.lastSeen()
	if v := seen.Values("Connection"); len(v) != 1 || !strings.Contains(strings.ToLower(v[0]), "upgrade") {
		t.Errorf("edge saw Connection = %v on the upgrade request, want one value with upgrade", v)
	}
	if v := seen.Values("Upgrade"); len(v) != 1 || !strings.EqualFold(v[0], "websocket") {
		t.Errorf("edge saw Upgrade = %v on the upgrade request, want [websocket]", v)
	}
}

// An ordinary request must not claim a protocol switch: "Connection:
// Upgrade" would cost the upstream its connection pool.
func TestOrdinaryRequestKeepsNoUpgrade(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, nil)
	decodeEcho(t, resp)

	seen := e.lastSeen()
	if v := seen.Values("Upgrade"); len(v) != 0 {
		t.Errorf("edge saw Upgrade = %v on an ordinary request, want none", v)
	}
	if v := seen.Values("Connection"); len(v) != 0 {
		t.Errorf("edge saw Connection = %v on an ordinary request, want none", v)
	}
}

// The switch is carried over even when the caller lists other tokens
// alongside it.
func TestUpgradeSurvivesOtherConnectionTokens(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := newProxy(t, e.URL+"/api", testClientID, testSecret)

	addr := strings.TrimPrefix(p.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", addr)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	seen := e.lastSeen()
	if v := seen.Values("Upgrade"); len(v) != 1 || !strings.EqualFold(v[0], "websocket") {
		t.Errorf("edge saw Upgrade = %v, want [websocket]", v)
	}
}

// Request logging must not break upgrades or flushing.
func TestLoggingHandlerKeepsUpgradeWorking(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	h := newHandler(route{upstream: mustParse(t, e.URL+"/api"), clientID: testClientID, secret: testSecret},
		settings{logRequests: true})
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)

	resp := do(t, http.MethodGet, p.URL+"/echo", nil, nil)
	decodeEcho(t, resp)

	addr := strings.TrimPrefix(p.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", addr)
	br := bufio.NewReader(conn)
	up, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if up.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", up.StatusCode)
	}
	conn.Write([]byte("hi"))
	got := make([]byte, 2)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "hi" {
		t.Errorf("echo = %q, want hi", got)
	}
}

func TestIsLoopback(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, true},
		{&net.TCPAddr{IP: net.ParseIP("::1"), Port: 8080}, true},
		{&net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8080}, false},
		{&net.TCPAddr{IP: net.ParseIP("192.168.1.5"), Port: 8080}, false},
		{&net.UnixAddr{Name: "/tmp/x.sock"}, false},
	}
	for _, c := range cases {
		if got := isLoopback(c.addr); got != c.want {
			t.Errorf("isLoopback(%v) = %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestParseUpstream(t *testing.T) {
	ok := []struct{ in, want string }{
		{"app.example.com", "https://app.example.com"},
		{"https://app.example.com", "https://app.example.com"},
		{"https://app.example.com/", "https://app.example.com"},
		{"https://app.example.com/api/", "https://app.example.com/api"},
		{" http://127.0.0.1:9000/base ", "http://127.0.0.1:9000/base"},
		{"https://app.example.com?x=1#f", "https://app.example.com"},
	}
	for _, c := range ok {
		u, err := parseUpstream(c.in)
		if err != nil {
			t.Errorf("parseUpstream(%q): %v", c.in, err)
			continue
		}
		if u.String() != c.want {
			t.Errorf("parseUpstream(%q) = %q, want %q", c.in, u, c.want)
		}
	}
	bad := []string{"", "   ", "ftp://app.example.com", "https://", "https://user:pass@app.example.com"}
	for _, in := range bad {
		if u, err := parseUpstream(in); err == nil {
			t.Errorf("parseUpstream(%q) = %q, want an error", in, u)
		}
	}
}

func TestRemoveCookie(t *testing.T) {
	h := http.Header{}
	h.Add("Cookie", "a=1; CF_Authorization=forged; b=2")
	h.Add("Cookie", "c=3")
	removeCookie(h, accessCookie)
	if got := h.Values("Cookie"); len(got) != 1 || got[0] != "a=1; b=2; c=3" {
		t.Errorf("Cookie = %v, want [a=1; b=2; c=3]", got)
	}

	h = http.Header{"Cookie": {"CF_Authorization=only"}}
	removeCookie(h, accessCookie)
	if got := h.Values("Cookie"); len(got) != 0 {
		t.Errorf("Cookie = %v, want none", got)
	}
}

func TestClassify(t *testing.T) {
	resp := func(status int, hdr map[string]string) *http.Response {
		h := http.Header{}
		for k, v := range hdr {
			h.Set(k, v)
		}
		return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), Header: h}
	}
	cases := []struct {
		name     string
		resp     *http.Response
		body     string
		rejected bool
		contains string
	}{
		{"ok", resp(200, map[string]string{"Cf-Ray": "r"}), "", false, "accepted"},
		{"edge 403", resp(403, map[string]string{"Cf-Ray": "r", "Content-Type": "text/html"}),
			"<html>Cloudflare Access</html>", true, "rejected"},
		{"edge 401 strict mode", resp(401, map[string]string{"Cf-Ray": "r", "Content-Type": "text/html"}),
			"<html>Cloudflare Access</html>", true, "rejected"},
		{"origin 403", resp(403, map[string]string{"Content-Type": "application/json"}),
			`{"error":"forbidden"}`, false, "origin"},
		{"origin 401", resp(401, map[string]string{"Content-Type": "application/json"}),
			`{"error":"unauthorized"}`, false, "origin itself refused"},
		{"login redirect", resp(302, map[string]string{"Location": "https://team.cloudflareaccess.com/cdn-cgi/access/login/x"}),
			"", true, "login page"},
		{"origin redirect", resp(302, map[string]string{"Location": "/elsewhere"}), "", false, "origin redirected"},
		{"edge 502", resp(502, map[string]string{"Cf-Ray": "r", "Content-Type": "text/html"}),
			"<html>cloudflare</html>", false, "Cloudflare answered"},
		{"origin 404", resp(404, map[string]string{"Content-Type": "application/json"}),
			`{"error":"not found"}`, false, "origin answered"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			verdict, rejected := classify(c.resp, []byte(c.body))
			if rejected != c.rejected {
				t.Errorf("rejected = %v, want %v (verdict: %s)", rejected, c.rejected, verdict)
			}
			if !strings.Contains(verdict, c.contains) {
				t.Errorf("verdict = %q, want it to mention %q", verdict, c.contains)
			}
		})
	}
}

func TestRunChecks(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	u := mustParse(t, e.URL+"/api")
	good := route{listen: "127.0.0.1:8080", upstream: u, clientID: testClientID, secret: testSecret}
	bad := route{listen: "127.0.0.1:8081", upstream: u, clientID: testClientID, secret: "wrong"}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()
	dead := route{listen: "127.0.0.1:8082", upstream: mustParse(t, "http://"+closedAddr), clientID: testClientID, secret: testSecret}

	t.Run("one accepted route", func(t *testing.T) {
		var out bytes.Buffer
		if err := runChecks([]route{good}, settings{}, "/echo", &out); err != nil {
			t.Fatalf("runChecks with a valid token: %v", err)
		}
		if !strings.Contains(out.String(), "Access accepted the service token") {
			t.Errorf("output = %q, want an accepted verdict", out.String())
		}
		if strings.Contains(out.String(), "== ") {
			t.Errorf("output = %q, want no route header for a single route", out.String())
		}
	})

	t.Run("one refused route", func(t *testing.T) {
		var out bytes.Buffer
		err := runChecks([]route{bad}, settings{}, "/echo", &out)
		if err == nil {
			t.Fatal("runChecks with a wrong secret returned no error")
		}
		if !strings.Contains(out.String(), "rejected the service token") {
			t.Errorf("output = %q, want a rejected verdict", out.String())
		}
	})

	t.Run("mixed routes", func(t *testing.T) {
		var out bytes.Buffer
		err := runChecks([]route{good, bad}, settings{}, "/echo", &out)
		if err == nil || !strings.Contains(err.Error(), "127.0.0.1:8081") {
			t.Fatalf("error = %v, want it to name the refused route", err)
		}
		text := out.String()
		if !strings.Contains(text, "== 127.0.0.1:8080 -> ") || !strings.Contains(text, "== 127.0.0.1:8081 -> ") {
			t.Errorf("output = %q, want a header per route", text)
		}
		if !strings.Contains(text, "Access accepted the service token") ||
			!strings.Contains(text, "rejected the service token") {
			t.Errorf("output = %q, want one verdict per route", text)
		}
	})

	t.Run("unreachable route", func(t *testing.T) {
		var out bytes.Buffer
		err := runChecks([]route{dead}, settings{}, "/echo", &out)
		if err == nil || !strings.Contains(err.Error(), "check failed for 127.0.0.1:8082") {
			t.Fatalf("error = %v, want a check failure naming the route", err)
		}
	})
}

// The upstream URL keeps a base path and never leaks a query into the origin.
func TestUpstreamBasePathAndQuery(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	p := httptest.NewServer(newHandler(
		route{upstream: mustParse(t, e.URL+"/api?ignored=1"), clientID: testClientID, secret: testSecret}, settings{}))
	t.Cleanup(p.Close)

	got := decodeEcho(t, do(t, http.MethodGet, p.URL+"/echo?keep=2", nil, nil))
	if got.Path != "/api/echo" || got.Query != "keep=2" {
		t.Errorf("origin saw %s?%s, want /api/echo?keep=2", got.Path, got.Query)
	}
}
