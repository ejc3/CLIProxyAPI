package clawmaster

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/tidwall/gjson"
)

type staticAWS struct{ v credentials.Value }

func (s staticAWS) Get() (credentials.Value, error) { return s.v, nil }

// AWS's published SigV4 example "get-vanilla" (the signature v4 test suite).
func TestSignAWSV4MatchesAWSsExample(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	at, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signAWSV4(req, nil, credentials.Value{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "service", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q\nwant %q", got, want)
	}
}

func TestBedrockTransportRewritesTheMessagesRequest(t *testing.T) {
	var got *http.Request
	var body []byte
	next := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r
		body, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
	})
	tr := &bedrockTransport{next: next, region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "AKID", SecretAccessKey: "secret", SessionToken: "token"}}}
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages?beta=true", strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":1}`))
	req.Header.Set("x-api-key", bedrockPlaceholderKey)
	req.Header.Set("anthropic-beta", "claude-code-20250219")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got.URL.String() != "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages?beta=true" {
		t.Fatalf("url = %s", got.URL)
	}
	if m := gjson.GetBytes(body, "model").String(); m != "anthropic.claude-opus-5-5" {
		t.Fatalf("model = %q", m)
	}
	if got.Header.Get("X-Api-Key") != "" || !strings.HasPrefix(got.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") {
		t.Fatalf("auth headers: x-api-key=%q authorization=%q", got.Header.Get("X-Api-Key"), got.Header.Get("Authorization"))
	}
	if got.Header.Get("X-Amz-Security-Token") != "token" || got.Header.Get("anthropic-beta") != "claude-code-20250219" {
		t.Fatalf("headers = %v", got.Header)
	}
	if got.ContentLength != int64(len(body)) {
		t.Fatalf("content length %d, body %d", got.ContentLength, len(body))
	}
}

// Bedrock refuses betas it does not know with a 400 naming them: the request goes once more without them, and
// later requests leave them out from the start.
func TestBedrockTransportLeavesOutRefusedBetas(t *testing.T) {
	var sent []string
	next := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		beta := r.Header.Get("Anthropic-Beta")
		sent = append(sent, beta)
		if strings.Contains(beta, "advisor-tool-2026-03-01") {
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Unexpected value(s) `advanced-tool-use-2025-11-20`, `advisor-tool-2026-03-01` for the `anthropic-beta` header. Please consult our documentation.\"}}"))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	tr := &bedrockTransport{next: next, region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, refused: &bedrockRefusedBetas{}}
	send := func() int {
		req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude-opus-5-5"}`))
		req.Header.Set("Anthropic-Beta", "claude-code-20250219,advanced-tool-use-2025-11-20")
		req.Header.Add("Anthropic-Beta", "advisor-tool-2026-03-01")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if status := send(); status != 200 || len(sent) != 2 || sent[1] != "claude-code-20250219" {
		t.Fatalf("status %d, sent %q", status, sent)
	}
	if status := send(); status != 200 || len(sent) != 3 || sent[2] != "claude-code-20250219" {
		t.Fatalf("the second request did not leave the refused betas out: status %d, sent %q", status, sent)
	}
	// Any other 400 is Bedrock's answer, passed on as it is.
	other := &bedrockTransport{next: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"prompt is too long"}}`))}, nil
	}), region: "us-east-1", creds: tr.creds, refused: &bedrockRefusedBetas{}}
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{}`))
	resp, err := other.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != 400 || !strings.Contains(string(body), "prompt is too long") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}

func TestBedrockTransportRefusesOtherAPIs(t *testing.T) {
	tr := &bedrockTransport{region: "us-east-1", creds: staticAWS{}}
	req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("a request other than Messages was sent to Bedrock")
	}
}

func TestBedrockCheckReadsServedModels(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch gjson.GetBytes(body, "model").String() {
		case "anthropic.claude-opus-5-5":
			_, _ = w.Write([]byte(`{"input_tokens":8}`))
		case "anthropic.denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := server.Client()
	base := client.Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Host = strings.TrimPrefix(server.URL, "https://")
		r.Host = r.URL.Host
		return base.RoundTrip(r)
	})
	check := newBedrockCheck("us-east-1", staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, client)
	for _, c := range []struct {
		model                         string
		served, reachable, conclusive bool
	}{
		{"claude-opus-5-5", true, true, true},
		{"claude-fable-5-2", false, true, true},
		{"denied", false, false, true},
	} {
		served, reachable, conclusive, why := check(context.Background(), c.model)
		if served != c.served || reachable != c.reachable || conclusive != c.conclusive {
			t.Fatalf("%s: served=%v reachable=%v conclusive=%v (%s)", c.model, served, reachable, conclusive, why)
		}
	}
	noCreds := newBedrockCheck("us-east-1", staticAWS{}, client)
	if _, reachable, conclusive, _ := noCreds(context.Background(), "claude-opus-5-5"); reachable || !conclusive {
		t.Fatal("missing AWS credentials must be a conclusive failure")
	}
}

// Against the real bedrock-mantle, with the environment's AWS credentials: CLAW_MASTER_BEDROCK_LIVE=us-east-1.
func TestBedrockLive(t *testing.T) {
	region := os.Getenv("CLAW_MASTER_BEDROCK_LIVE")
	if region == "" {
		t.Skip("set CLAW_MASTER_BEDROCK_LIVE to a region to run against Bedrock")
	}
	check := newBedrockCheck(region, newAWSCredentials(), &http.Client{Timeout: 20 * time.Second})
	for _, model := range []string{"claude-opus-5-5", "claude-haiku-4-5", "claude-fable-5-2"} {
		served, reachable, conclusive, why := check(context.Background(), model)
		t.Logf("%s: served=%v reachable=%v conclusive=%v (%s)", model, served, reachable, conclusive, why)
		if !reachable || !conclusive {
			t.Fatalf("%s: Bedrock not reached: %s", model, why)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Replays a captured Claude Code request ({"path","headers","body"} as JSON) to the real bedrock-mantle:
// CLAW_MASTER_BEDROCK_LIVE=us-east-1 CLAW_MASTER_BEDROCK_REPLAY=captured.json.
func TestBedrockLiveReplay(t *testing.T) {
	region, path := os.Getenv("CLAW_MASTER_BEDROCK_LIVE"), os.Getenv("CLAW_MASTER_BEDROCK_REPLAY")
	if region == "" || path == "" {
		t.Skip("set CLAW_MASTER_BEDROCK_LIVE and CLAW_MASTER_BEDROCK_REPLAY to replay a request to Bedrock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	captured := gjson.ParseBytes(raw)
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com"+captured.Get("path").String(), strings.NewReader(captured.Get("body").Raw))
	captured.Get("headers").ForEach(func(k, v gjson.Result) bool {
		name := strings.ToLower(k.String())
		if strings.HasPrefix(name, "anthropic-") || name == "content-type" || name == "x-app" || name == "accept-encoding" {
			req.Header.Set(k.String(), v.String())
		}
		return true
	})
	client := &http.Client{Transport: &bedrockTransport{region: region, creds: newAWSCredentials(), refused: &bedrockRefusedBetas{}}, Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	t.Logf("status %d, %d bytes: %.600s", resp.StatusCode, len(body), body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Bedrock refused the replayed request: %d", resp.StatusCode)
	}
}

// Bedrock cannot verify a thinking block signed elsewhere: the request goes once more without earlier thinking,
// everything else kept.
func TestBedrockTransportDropsThinkingItCannotVerify(t *testing.T) {
	var bodies []string
	next := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if strings.Contains(string(b), `"signature"`) {
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"messages.1.content.0: Invalid `signature` in `thinking` block\"}}"))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	tr := &bedrockTransport{next: next, region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, refused: &bedrockRefusedBetas{}}
	body := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"q"},{"role":"assistant","content":[{"type":"thinking","thinking":"t","signature":"s"},{"type":"redacted_thinking","data":"d"},{"type":"tool_use","id":"u","name":"calc","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"u","content":"391"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(bodies) != 2 {
		t.Fatalf("status %d after %d sends", resp.StatusCode, len(bodies))
	}
	content := gjson.Get(bodies[1], "messages.1.content")
	if len(content.Array()) != 1 || content.Get("0.type").String() != "tool_use" || gjson.Get(bodies[1], "messages.2.content.0.content").String() != "391" {
		t.Fatalf("resent %s", bodies[1])
	}
}

// Concurrent requests refused for the same beta each send again, though only the first finds it new.
func TestBedrockTransportResendsEveryRequestRefusedForABeta(t *testing.T) {
	refusal := "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Unexpected value(s) `advisor-tool-2026-03-01` for the `anthropic-beta` header.\"}}"
	tr := &bedrockTransport{region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, refused: &bedrockRefusedBetas{}}
	var betas []string
	tr.next = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		betas = append(betas, r.Header.Get("Anthropic-Beta"))
		if strings.Contains(r.Header.Get("Anthropic-Beta"), "advisor-tool") {
			// Another request, refused at the same time, learned it while this one was out.
			tr.refused.learn([]string{"advisor-tool-2026-03-01"})
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(refusal))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Anthropic-Beta", "claude-code-20250219,advisor-tool-2026-03-01")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(betas) != 2 || betas[1] != "claude-code-20250219" {
		t.Fatalf("status %d, sent %q", resp.StatusCode, betas)
	}
}

// A refusal that came gzipped is still read, and the body passed on is whole.
func TestBedrockTransportReadsAGzippedRefusal(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write([]byte("{\"type\":\"error\",\"error\":{\"message\":\"messages.1.content.0: Invalid `signature` in `thinking` block\"}}"))
	_ = zw.Close()
	raw := zipped.Bytes()
	sends := 0
	tr := &bedrockTransport{region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, refused: &bedrockRefusedBetas{},
		next: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sends++
			if r.Header.Get("Accept-Encoding") != "gzip" {
				t.Fatalf("Accept-Encoding %q", r.Header.Get("Accept-Encoding"))
			}
			return &http.Response{StatusCode: 400, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
	body := `{"model":"m","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"t","signature":"s"},{"type":"text","text":"a"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	if sends != 2 || !bytes.Equal(got, raw) {
		t.Fatalf("sends=%d, body passed on intact=%v", sends, bytes.Equal(got, raw))
	}
}

// A refusal larger than what is read to match it reaches the caller byte for byte; the resend drops the thinking.
func TestBedrockTransportPassesALargeRefusalOnWhole(t *testing.T) {
	big := []byte("{\"type\":\"error\",\"error\":{\"message\":\"" + strings.Repeat("x", 200<<10) + "\"}}")
	tr := &bedrockTransport{region: "us-east-1", creds: staticAWS{credentials.Value{AccessKeyID: "a", SecretAccessKey: "b"}}, refused: &bedrockRefusedBetas{},
		next: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(big))}, nil
		})}
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(got, big) {
		t.Fatalf("passed on %d of %d bytes", len(got), len(big))
	}
	var resent []string
	tr.next = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		resent = append(resent, string(b))
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("Accept-Encoding identity became %q", r.Header.Get("Accept-Encoding"))
		}
		if len(resent) == 1 {
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("Invalid `signature` in `thinking` block"))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	req, _ = http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"m","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"t","signature":"s"},{"type":"text","text":"a"}]}]}`))
	req.Header.Set("Accept-Encoding", "identity")
	if resp, err = tr.RoundTrip(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if len(resent) != 2 || strings.Contains(resent[1], "thinking") || !strings.Contains(resent[1], `"text":"a"`) {
		t.Fatalf("resent %q", resent)
	}
}
