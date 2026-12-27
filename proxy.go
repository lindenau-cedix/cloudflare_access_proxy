package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

const (
	clientIDHeader = "CF-Access-Client-Id"
	secretHeader   = "CF-Access-Client-Secret"
	accessCookie   = "CF_Authorization"
)

// accessHeaders are the headers Cloudflare Access evaluates. Whatever a local
// caller sends under these names is dropped before the request leaves the
// proxy, so a caller can neither override the service token nor forge an
// identity assertion.
var accessHeaders = []string{
	clientIDHeader,
	secretHeader,
	"Cf-Access-Jwt-Assertion",
	"Cf-Access-Authenticated-User-Email",
}

// forwardedHeaders are caller-supplied hints about the client address. The
// edge is the authority on that, so the proxy removes them instead of
// relaying values a local caller made up.
var forwardedHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"Forwarded",
}

// parseUpstream accepts a full URL or a bare host (which gets https://). A
// base path is kept and prefixed to every request path.
func parseUpstream(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("upstream is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("upstream scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream %q has no host", raw)
	}
	if u.User != nil {
		return nil, errors.New("upstream must not carry userinfo; authenticate with the Access service token")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func newTransport(s settings) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: s.responseHeaderTimeout,
		ReadBufferSize:        32 << 10,
		WriteBufferSize:       32 << 10,
		// HTTP/1.1 only: Go's HTTP/2 client refuses requests that carry
		// Connection: Upgrade, which would break WebSocket upgrades.
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
}

func newHandler(r route, s settings) http.Handler {
	rp := &httputil.ReverseProxy{
		Transport: newTransport(s),
		// Flush as data arrives so server-sent events and other open-ended
		// responses are not held back in a buffer.
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Routes the request to the upstream scheme, host and base path,
			// and rewrites Host to the upstream host, which is what the edge
			// expects.
			pr.SetURL(r.upstream)
			sanitize(pr.Out.Header)
			pr.Out.Header.Set(clientIDHeader, r.clientID)
			pr.Out.Header.Set(secretHeader, r.secret)
			forwardUpgrade(pr.In.Header, pr.Out.Header)
		},
		ModifyResponse: func(resp *http.Response) error {
			// The edge advertises its own alternative endpoints (HTTP/3). A
			// local caller that honoured them would leave the proxy and reach
			// the edge without the service token, so drop the hint.
			resp.Header.Del("Alt-Svc")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// context.Canceled means the local caller hung up; that is not an
			// upstream failure worth a log line.
			if !errors.Is(err, context.Canceled) {
				log.Printf("upstream %s %s: %v", r.Method, r.URL.Path, err)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, "cfproxy: upstream request failed\n")
		},
	}
	if !s.logRequests {
		return rp
	}
	return logRequests(rp, r.listen)
}

// isLoopback reports whether a listener is reachable only from this host.
func isLoopback(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	return ok && tcp.IP.IsLoopback()
}

func sanitize(h http.Header) {
	for _, name := range accessHeaders {
		h.Del(name)
	}
	for _, name := range forwardedHeaders {
		h.Del(name)
	}
	removeCookie(h, accessCookie)
}

// forwardUpgrade carries the protocol switch of the inbound request over to
// the outbound one: a request that asks for a switch has to reach the
// upstream as such, or the upstream answers the handshake with an ordinary
// response and the switch never happens.
//
// ReverseProxy already puts the upgrade back after it strips the hop-by-hop
// headers, but the proxy says it out loud, the way a reverse proxy in nginx
// does with "proxy_http_version 1.1" and "proxy_set_header Upgrade". A
// request that asks for no switch keeps none: "Connection: Upgrade" on an
// ordinary request would cost the upstream its connection pool.
func forwardUpgrade(in, out http.Header) {
	if !headerHasToken(in, "Connection", "upgrade") {
		return
	}
	proto := strings.TrimSpace(in.Get("Upgrade"))
	if proto == "" {
		return
	}
	out.Set("Connection", "Upgrade")
	out.Set("Upgrade", proto)
}

// headerHasToken reports whether a header carries the given token among its
// comma-separated values.
func headerHasToken(h http.Header, name, token string) bool {
	for _, line := range h.Values(name) {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// removeCookie drops one cookie from every Cookie header and keeps the rest.
func removeCookie(h http.Header, name string) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	h.Del("Cookie")
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if key, _, _ := strings.Cut(part, "="); strings.EqualFold(strings.TrimSpace(key), name) {
				continue
			}
			kept = append(kept, part)
		}
	}
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

// statusRecorder notes the status and size of a response for the access log.
// Unwrap, Flush and Hijack keep the underlying writer reachable, so upgrades
// and flushing still work through it.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("cfproxy: connection cannot be hijacked")
	}
	if s.status == 0 {
		s.status = http.StatusSwitchingProtocols
	}
	return hj.Hijack()
}

func logRequests(next http.Handler, listener string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		log.Printf("%s %s %s %s %d %dB %s", listener, host, r.Method, r.URL.RequestURI(), status, rec.bytes,
			time.Since(start).Round(time.Millisecond))
	})
}

// checkRoute sends one request upstream with the service token and reports how
// it was answered, so a token or policy problem can be told apart from an
// origin problem without reading the access log. It says whether the edge
// refused the token.
func checkRoute(r route, s settings, path string, out io.Writer) (rejected bool, err error) {
	target := r.upstream.JoinPath(path)
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set(clientIDHeader, r.clientID)
	req.Header.Set(secretHeader, r.secret)
	client := &http.Client{
		Transport: newTransport(s),
		Timeout:   30 * time.Second,
		// A rejected service token can come back as a redirect to the Access
		// login page; following it would turn the failure into a 200 of HTML.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("request to %s failed: %w", target.Host, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	fmt.Fprintf(out, "GET %s\n", target)
	fmt.Fprintf(out, "status: %s\n", resp.Status)
	if ray := resp.Header.Get("Cf-Ray"); ray != "" {
		fmt.Fprintf(out, "cf-ray: %s (answered by Cloudflare)\n", ray)
	} else {
		fmt.Fprintf(out, "cf-ray: absent (this answer probably did not come from the Cloudflare edge)\n")
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		fmt.Fprintf(out, "content-type: %s\n", ct)
	}
	verdict, rejected := classify(resp, body)
	fmt.Fprintf(out, "verdict: %s\n", verdict)
	return rejected, nil
}

// runChecks checks every route and fails if any token was refused or any
// route could not be reached.
func runChecks(routes []route, s settings, path string, out io.Writer) error {
	var refused, broken []string
	for i, r := range routes {
		if len(routes) > 1 {
			if i > 0 {
				fmt.Fprintln(out)
			}
			fmt.Fprintf(out, "== %s -> %s\n", r.listen, r.upstream.Redacted())
		}
		rejected, err := checkRoute(r, s, path, out)
		switch {
		case err != nil:
			fmt.Fprintf(out, "error: %v\n", err)
			broken = append(broken, r.listen)
		case rejected:
			refused = append(refused, r.listen)
		}
	}
	switch {
	case len(refused) == 0 && len(broken) == 0:
		return nil
	case len(refused) > 0 && len(broken) > 0:
		return fmt.Errorf("the Access service token was not accepted for %s; check failed for %s",
			strings.Join(refused, ", "), strings.Join(broken, ", "))
	case len(refused) > 0:
		if len(routes) == 1 {
			return errors.New("the Access service token was not accepted")
		}
		return fmt.Errorf("the Access service token was not accepted for %s", strings.Join(refused, ", "))
	default:
		return fmt.Errorf("check failed for %s", strings.Join(broken, ", "))
	}
}

// classify turns an upstream answer into a verdict and says whether the edge
// refused the service token. The split between "the edge said no" and "the
// origin said no" rests on the status plus the shape of the body, because the
// proxy cannot ask Cloudflare what it decided.
func classify(resp *http.Response, body []byte) (verdict string, rejected bool) {
	lower := strings.ToLower(string(body))
	html := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
	fromEdge := resp.Header.Get("Cf-Ray") != ""
	edgePage := html && fromEdge && (strings.Contains(lower, "cloudflare") || strings.Contains(lower, "access"))
	loc := resp.Header.Get("Location")

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return "Access accepted the service token and the origin answered.", false
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		if strings.Contains(loc, "cloudflareaccess.com") || strings.Contains(loc, "/cdn-cgi/access/login") {
			return "Access sent the request to its login page: no policy of this application admits " +
				"the service token (the policy action has to be Service Auth).", true
		}
		if loc == "" {
			return "Access accepted the service token; the answer is a redirect without a Location header.", false
		}
		return fmt.Sprintf("Access accepted the service token; the origin redirected to %s.", loc), false
	case (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized) && edgePage:
		return fmt.Sprintf("Access rejected the service token at the edge (%d): the Client ID or Secret "+
			"is wrong, revoked or expired, or no policy admits this service token.", resp.StatusCode), true
	case resp.StatusCode == http.StatusForbidden:
		return "403 without a Cloudflare error page: Access let the request through and the origin " +
			"refused it.", false
	case resp.StatusCode == http.StatusUnauthorized:
		return "Access accepted the service token; the origin itself refused the request (401). " +
			"The proxy adds no origin credentials, so the origin must not require its own.", false
	case edgePage:
		return fmt.Sprintf("Cloudflare answered %s with its own error page, so the request did not reach "+
			"the origin: check the hostname of the upstream.", resp.Status), false
	default:
		return fmt.Sprintf("Access let the request through; the origin answered %s.", resp.Status), false
	}
}
