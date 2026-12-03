package clawmaster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/minio/minio-go/v7/pkg/credentials"
	runtimeexecutor "github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/tidwall/gjson"
)

// A fake upstream: subscriptions answer with their weekly limit, Bedrock with a message. No request leaves the test.
type bedrockIntegrationTransport struct {
	mu      sync.Mutex
	bedrock []*http.Request
	bodies  [][]byte
}

func (rt *bedrockIntegrationTransport) RoundTripperFor(auth *coreauth.Auth) http.RoundTripper {
	kind := auth.AuthKind()
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := []byte{}
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
		}
		headers := http.Header{"Content-Type": {"application/json"}}
		switch {
		case r.Method == http.MethodGet && r.URL.String() == ClaudeOAuthUsageEndpoint:
			return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(`{"seven_day":{"utilization":0,"resets_at":"2099-01-01T00:00:00Z"}}`)), Request: r}, nil
		case r.URL.Host == "api.anthropic.com" && kind == coreauth.AuthKindOAuth:
			headers.Set("Anthropic-Ratelimit-Unified-Status", "rejected")
			headers.Set("Anthropic-Ratelimit-Unified-7d-Status", "rejected")
			headers.Set("Anthropic-Ratelimit-Unified-7d-Utilization", "1")
			headers.Set("Anthropic-Ratelimit-Unified-7d-Reset", "4070908800")
			headers.Set("Retry-After", "60")
			return &http.Response{StatusCode: 429, Header: headers, Body: io.NopCloser(strings.NewReader(`{"type":"error","error":{"type":"rate_limit_error","message":"synthetic weekly limit"}}`)), Request: r}, nil
		case r.URL.Host == "bedrock-mantle.us-east-1.api.aws":
			rt.mu.Lock()
			rt.bedrock = append(rt.bedrock, r)
			rt.bodies = append(rt.bodies, body)
			rt.mu.Unlock()
			return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(`{"type":"message","model":"claude-synthetic","content":[{"type":"text","text":"from Bedrock"}]}`)), Request: r}, nil
		}
		return nil, errors.New("synthetic transport rejects " + r.URL.String())
	})
}

// An app's request goes through the real Claude executor to Bedrock, signed with SigV4, the model under Bedrock's
// prefix, and no API key or OAuth token on it. Claude Code through the proxy, every subscription out, does not.
func TestBedrockBackupEndToEnd(t *testing.T) {
	t.Run("an app's call goes to Bedrock", func(t *testing.T) { bedrockEndToEnd(t, "Anthropic/Python 0.70.0", true) })
	t.Run("claude -p through the API endpoint goes to Bedrock", func(t *testing.T) {
		bedrockEndToEnd(t, "claude-cli/2.1.900 (external, sdk-cli)", true)
	})
	t.Run("claude -p through the proxy does not", func(t *testing.T) {
		bedrockEndToEnd(t, "claude-cli/2.1.332 (external, sdk-cli)", false)
	})
}

func bedrockEndToEnd(t *testing.T, userAgent string, wantBedrock bool) {
	forgetClaudeCodeVersions(t)
	credentialsList := make([]BackendCredential, 0, 2)
	for index := 1; index <= 2; index++ {
		opts := writeSyntheticBackendCredential(t, canonicalTestTempDir(t), "selected.json", map[string]any{
			"type": "claude", "access_token": fmt.Sprintf("sk-ant-oat01-synthetic-bedrock-%d", index),
			"account_uuid": fmt.Sprintf("bbbbbbbb-aaaa-4aaa-8aaa-aaaaaaaaaaa%d", index), "claude_device_ids": []string{integrationClaudeDevice},
		})
		credentialsList = append(credentialsList, BackendCredential{AuthDir: opts.AuthDir, Provider: "claude", AuthID: opts.AuthID})
	}
	backend, err := NewBackendSeries(t.Context(), BackendSeriesOptions{
		Credentials: credentialsList, Backups: []BackendBackup{{Name: "bedrock", BedrockRegion: "us-east-1"}},
		QuotaRequest: func(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"seven_day":{"utilization":0,"resets_at":"2099-01-01T00:00:00Z"}}`))}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	bedrockID := backend.authIDs[2]
	if auth, ok := backend.manager.GetByID(bedrockID); !ok || auth.Attributes[coreauth.AttributeAPIKey] != bedrockPlaceholderKey {
		t.Fatal("the Bedrock backup is not a placeholder API-key credential")
	}
	backend.seriesSelector.setBackupModel(bedrockID, "claude-synthetic", true, "test")
	cfg := backendConfig(credentialsList[0].AuthDir)
	cfg.ProxyURL, cfg.MaxRetryCredentials = "", len(backend.authIDs)
	transport := &bedrockIntegrationTransport{}
	backend.manager.SetConfig(cfg)
	backend.manager.SetRoundTripperProvider(transport)
	aws := staticAWS{credentials.Value{AccessKeyID: "AKIDSYNTHETIC", SecretAccessKey: "synthetic-secret", SessionToken: "synthetic-session"}}
	backend.manager.RegisterExecutor(withBedrockBackup(runtimeexecutor.NewClaudeExecutor(cfg), bedrockID, "us-east-1", aws))

	body := `{"model":"claude-synthetic","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`
	if !wantBedrock {
		// Claude Code through the proxy: what handleAPI hands the backend.
		request := httptest.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
		request.Header.Set("X-Claude-Code-Session-Id", integrationClaudeSession)
		request.Header.Set("User-Agent", userAgent)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Anthropic-Version", "2023-06-01")
		request = request.WithContext(coreexecutor.WithNativeClaudeProtocolHeaders(request.Context(), request.Header))
		response := httptest.NewRecorder()
		backend.Handler().ServeHTTP(response, request)
		transport.mu.Lock()
		defer transport.mu.Unlock()
		if response.Code != http.StatusTooManyRequests || len(transport.bedrock) != 0 {
			t.Fatalf("Claude Code through the proxy: status=%d, %d requests to Bedrock", response.Code, len(transport.bedrock))
		}
		return
	}
	// An app: through a real API listener, as the tunnel delivers it (Cloudflare Access's headers, an SDK's dummy key).
	certs, err := loadOrCreatePersistentCertificate(filepath.Join(canonicalTestTempDir(t), "state"), []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := startServerProxy(certs, "127.0.0.1:0", "", "127.0.0.1:0", backend.Handler())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+proxy.APIAddr()+"/v1/messages", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Anthropic-Version", "2023-06-01")
	request.Header.Set("X-Api-Key", "unused")
	request.Header.Set("Cf-Access-Jwt-Assertion", "synthetic.jwt.value")
	request.Header.Set("Cf-Access-Client-Secret", "synthetic-client-secret")
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(client.CloseIdleConnections)
	resp, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(got), "from Bedrock") {
		sel := backend.seriesSelector
		sel.mu.Lock()
		t.Logf("exhausted=%v usable=%q state=%s models=%v", sel.subscriptionsExhaustedLocked(), sel.usableBackupsLocked("claude-synthetic", true), sel.backupStateLocked(), sel.backupStates[bedrockID].models)
		sel.mu.Unlock()
		t.Fatalf("status=%d body=%s", resp.StatusCode, got)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.bedrock) != 1 {
		t.Fatalf("%d requests reached Bedrock", len(transport.bedrock))
	}
	sent, sentBody := transport.bedrock[0], transport.bodies[0]
	if sent.URL.Path != "/anthropic/v1/messages" || gjson.GetBytes(sentBody, "model").String() != "anthropic.claude-synthetic" {
		t.Fatalf("Bedrock got %s with model %q", sent.URL, gjson.GetBytes(sentBody, "model").String())
	}
	if !strings.HasPrefix(sent.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDSYNTHETIC/") || sent.Header.Get("X-Amz-Security-Token") != "synthetic-session" {
		t.Fatalf("not signed: %q", sent.Header.Get("Authorization"))
	}
	if sent.Header.Get("X-Api-Key") != "" || strings.Contains(string(sentBody), "sk-ant-oat01") || strings.Contains(sent.Header.Get("Authorization"), "Bearer") {
		t.Fatal("an API key or subscription token reached Bedrock")
	}
	for name := range sent.Header {
		if strings.HasPrefix(strings.ToLower(name), "cf-") {
			t.Fatalf("the tunnel's header %s reached Bedrock", name)
		}
	}
	// Only Claude Code's own requests set the version the pool's usage polls present.
	if strings.Contains(claudeCodeUserAgent(), "2.1.900") {
		t.Fatalf("an app's User-Agent set the pool's Claude Code version: %q", claudeCodeUserAgent())
	}
}
