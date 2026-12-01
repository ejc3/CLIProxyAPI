package clawmaster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type appAPISeen struct {
	path      string
	query     string
	apiCaller bool
	client    string
	header    http.Header
}

// startAppAPIProxy: a server proxy with the open listener and the apps' API listener, whose inference handler
// records what each request carried.
func startAppAPIProxy(t *testing.T) (*processCertificate, *Proxy, func() []appAPISeen) {
	t.Helper()
	certs, err := loadOrCreatePersistentCertificate(filepath.Join(canonicalTestTempDir(t), "state"), []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []appAPISeen
	proxy, err := startServerProxy(certs, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, appAPISeen{r.URL.Path, r.URL.RawQuery, isAPICaller(r.Context()), clientFromContext(r.Context()), r.Header.Clone()})
		mu.Unlock()
		_, _ = io.WriteString(w, "served")
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return certs, proxy, func() []appAPISeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]appAPISeen(nil), seen...)
	}
}

func appAPIDo(t *testing.T, method, target string, header http.Header, body string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(got)
}

// The apps' listener serves the Messages API itself: its requests are API callers, named "api", with no
// credential or tunnel header left on them and no query.
func TestTheAppAPIListenerMarksItsRequestsAndDropsTheTunnelsHeaders(t *testing.T) {
	_, proxy, seen := startAppAPIProxy(t)
	if proxy.APIAddr() == "" || proxy.APIAddr() == proxy.OpenAddr() {
		t.Fatalf("API address %q", proxy.APIAddr())
	}
	header := http.Header{
		"Content-Type": {"application/json"}, "Anthropic-Version": {"2023-06-01"}, "Anthropic-Beta": {"example-beta"},
		"User-Agent": {"Anthropic/Python 0.70.0"}, "X-Api-Key": {"sdk-placeholder"}, "Authorization": {"Bearer placeholder"},
		"Cf-Access-Client-Id": {"id.access"}, "Cf-Access-Client-Secret": {"synthetic-secret"}, "Cf-Access-Jwt-Assertion": {"a.b.c"},
		"Cf-Connecting-Ip": {"192.0.2.1"}, "Cf-Ray": {"ray"}, "Cdn-Loop": {"cloudflare"}, "True-Client-Ip": {"192.0.2.1"},
		"X-Forwarded-For": {"192.0.2.1"},
	}
	for _, path := range []string{"/v1/messages?beta=true", "/v1/messages/count_tokens"} {
		if status, body := appAPIDo(t, http.MethodPost, "http://"+proxy.APIAddr()+path, header, `{}`); status != http.StatusOK || body != "served" {
			t.Fatalf("%s: %d %q", path, status, body)
		}
	}
	got := seen()
	if len(got) != 2 || got[0].path != "/v1/messages" || got[1].path != "/v1/messages/count_tokens" {
		t.Fatalf("seen %+v", got)
	}
	for _, s := range got {
		if !s.apiCaller || s.client != appAPIClient || s.query != "" {
			t.Fatalf("apiCaller=%v client=%q query=%q", s.apiCaller, s.client, s.query)
		}
		for name := range s.header {
			if lower := strings.ToLower(name); strings.HasPrefix(lower, "cf-") || lower == "cdn-loop" || lower == "true-client-ip" ||
				lower == "x-api-key" || lower == "authorization" || strings.HasPrefix(lower, "x-forwarded-") {
				t.Fatalf("%s reached the backend", name)
			}
		}
		if s.header.Get("Anthropic-Beta") != "example-beta" || s.header.Get("Anthropic-Version") != "2023-06-01" {
			t.Fatalf("the protocol headers did not reach the backend: %v", s.header)
		}
	}
}

// Nothing but the two inference routes, by POST, uncompressed, is served there.
func TestTheAppAPIListenerServesNothingElse(t *testing.T) {
	_, proxy, seen := startAppAPIProxy(t)
	base := "http://" + proxy.APIAddr()
	for _, c := range []struct {
		method, path string
		header       http.Header
		want         int
	}{
		{http.MethodGet, "/v1/models", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/complete", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/messages/batches", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/../v1/messages", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/messages", nil, http.StatusMethodNotAllowed},
		{http.MethodGet, proxyProbePath, nil, http.StatusNotFound},
		{http.MethodPost, "/v1/messages", http.Header{"Content-Encoding": {"gzip"}}, http.StatusUnsupportedMediaType},
		{http.MethodPost, "/v1/messages", nil, http.StatusUnsupportedMediaType},
		{http.MethodPost, "/v1/messages", http.Header{"Content-Type": {"text/plain"}}, http.StatusUnsupportedMediaType},
		{http.MethodPost, "/v1/messages", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, http.StatusUnsupportedMediaType},
	} {
		status, body := appAPIDo(t, c.method, base+c.path, c.header, `{}`)
		if status != c.want || !strings.Contains(body, `"type":"error"`) {
			t.Fatalf("%s %s: %d %q, want %d and an API error", c.method, c.path, status, body, c.want)
		}
	}
	// A CONNECT, as a proxy client would send, is not served either.
	conn, err := net.Dial("tcp", proxy.APIAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
	reply := make([]byte, 12)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) == "HTTP/1.1 200" {
		t.Fatalf("CONNECT: %q %v", reply, err)
	}
	if n := len(seen()); n != 0 {
		t.Fatalf("%d requests reached the backend", n)
	}
}

// Claude Code's requests through the proxy, on either listener, are not API callers.
func TestProxyRequestsAreNotAPICallers(t *testing.T) {
	certs, proxy, seen := startAppAPIProxy(t)
	roots := x509.NewCertPool()
	roots.AddCert(certs.ca)
	transport := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: proxy.OpenAddr()}),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(transport.CloseIdleConnections)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+masterAPIHost+"/v1/messages", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := seen(); len(got) != 1 || got[0].apiCaller || got[0].client == appAPIClient {
		t.Fatalf("seen %+v", got)
	}
}

func TestTheAppAPIListenerRefusesAnythingButLoopback(t *testing.T) {
	certs, err := loadOrCreatePersistentCertificate(filepath.Join(canonicalTestTempDir(t), "state"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:8445", "localhost:8445"} {
		if proxy, err := startServerProxy(certs, "127.0.0.1:0", "", bad, http.NotFoundHandler()); err == nil {
			_ = proxy.Close()
			t.Fatalf("API listener on %q was accepted", bad)
		}
	}
}

// A stopping server without a balancer lets an app's running request finish and turns a new one away with the
// retryable 529; once closed, the API listener is gone.
func TestTheAppAPIListenerDrainsAndCloses(t *testing.T) {
	certs, err := loadOrCreatePersistentCertificate(filepath.Join(canonicalTestTempDir(t), "state"), []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var first sync.Once
	proxy, err := startServerProxy(certs, "127.0.0.1:0", "", "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held := false
		first.Do(func() { held = true })
		if held {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, "served")
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	base := "http://" + proxy.APIAddr() + "/v1/messages"
	json := http.Header{"Content-Type": {"application/json"}}
	type result struct {
		status int
		body   string
	}
	running := make(chan result, 1)
	go func() {
		request, err := http.NewRequest(http.MethodPost, base, strings.NewReader(`{}`))
		if err != nil {
			running <- result{body: err.Error()}
			return
		}
		request.Header.Set("Content-Type", "application/json")
		transport := &http.Transport{Proxy: nil}
		defer transport.CloseIdleConnections()
		resp, err := (&http.Client{Transport: transport}).Do(request)
		if err != nil {
			running <- result{body: err.Error()}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		got, _ := io.ReadAll(resp.Body)
		running <- result{resp.StatusCode, string(got)}
	}()
	select {
	case <-entered:
	case got := <-running:
		t.Fatalf("the request to hold ended first: %+v", got)
	case <-time.After(2 * time.Minute):
		t.Fatal("hang guard: the request to hold never reached the handler")
	}
	drained := make(chan struct{})
	go func() { proxy.Drain(time.Minute); close(drained) }()
	guard := time.Now().Add(2 * time.Minute)
	for !proxy.isDraining() {
		if time.Now().After(guard) {
			t.Fatal("hang guard: the proxy never began draining")
		}
		runtime.Gosched()
	}
	if status, body := appAPIDo(t, http.MethodPost, base, json, `{}`); status != 529 || !strings.Contains(body, "overloaded_error") {
		t.Fatalf("a new request while draining: %d %q", status, body)
	}
	close(release)
	if got := <-running; got.status != http.StatusOK || got.body != "served" {
		t.Fatalf("the running request: %+v", got)
	}
	<-drained
	_ = proxy.Close()
	if conn, err := net.Dial("tcp", proxy.APIAddr()); err == nil {
		_ = conn.Close()
		t.Fatal("the API listener still accepts after Close")
	}
}

// An app's refusal is a plain 429 naming the reason: none of the subscription rate-limit headers or text a Claude Code
// session reads as its own account's weekly limit.
func TestAnAppsRefusalIsAPlain429(t *testing.T) {
	rec := httptest.NewRecorder()
	writeBackendRefusal(rec, &backendRefusalError{kind: backendRefusalQuota, apiCaller: true, reason: "no credit key, Bedrock or paid key can take claude-test now"})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "no credit key") || !strings.Contains(rec.Body.String(), "rate_limit_error") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	for name := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(name), "anthropic-ratelimit") {
			t.Fatalf("%s on an app's refusal", name)
		}
	}
}
