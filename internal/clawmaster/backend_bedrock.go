package clawmaster

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7/pkg/credentials"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Claude in Amazon Bedrock, through its bedrock-mantle endpoint, is the backup after the API credits. Its Messages
// API takes the Anthropic request and answers in Anthropic's format (SSE when streaming), so the Claude executor's
// request goes out as it is with three changes (bedrockTransport): the host and path
// (bedrock-mantle.<region>.api.aws/anthropic/v1/...), the model under Bedrock's "anthropic." prefix, and AWS SigV4
// from the environment's or the instance's credentials in place of an API key.
//
// Checked 2026-12-01 in us-east-1: Opus 5.5, Opus 5, Sonnet 5, Opus 4.8 and Haiku 4.5 are served; Sonnet 5.5,
// Haiku 5.5 and Fable 5.2 answer 404, and us-west-2 served none of them. Which models it serves is read with a
// token count per model (bedrockModelCheck), not assumed.

const (
	bedrockService     = "bedrock-mantle"
	bedrockModelPrefix = "anthropic."
	// bedrockPlaceholderKey makes the executor take its API-key path; bedrockTransport removes it before sending.
	bedrockPlaceholderKey = "bedrock-sigv4"
)

func bedrockBaseURL(region string) string {
	return "https://bedrock-mantle." + region + ".api.aws/anthropic"
}

// validBedrockRegion accepts AWS region names (us-east-1), so a region cannot reshape the endpoint's host.
func validBedrockRegion(region string) bool {
	if region == "" || len(region) > 32 {
		return false
	}
	for _, c := range region {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// bedrockModel is the model as Bedrock names it.
func bedrockModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" || strings.HasPrefix(model, bedrockModelPrefix) {
		return model
	}
	return bedrockModelPrefix + model
}

type awsCredentialSource interface {
	Get() (credentials.Value, error)
}

// newAWSCredentials: AWS_ACCESS_KEY_ID and friends when set, else the EC2 instance role (IMDSv2), refreshed as
// they near expiry.
func newAWSCredentials() awsCredentialSource {
	return credentials.NewChainCredentials([]credentials.Provider{
		&credentials.EnvAWS{},
		&credentials.IAM{Client: &http.Client{Timeout: 10 * time.Second}},
	})
}

// bedrockTransport sends a Claude Messages request to bedrock-mantle instead of api.anthropic.com.
type bedrockTransport struct {
	next   http.RoundTripper
	region string
	creds  awsCredentialSource
	now    func() time.Time
	// refused: the anthropic-beta values Bedrock has refused, shared by every request (nil: none kept).
	refused *bedrockRefusedBetas
}

// bedrockRefusedBetas are the anthropic-beta values Bedrock answers 400 to. Claude Code sends betas Bedrock does not
// know (advanced-tool-use-2025-11-20 and advisor-tool-2026-03-01 on 2026-12-01, which it refuses with "Unexpected
// value(s) ... for the `anthropic-beta` header"); the request it refuses is sent once more without them, and later
// requests leave them out from the start.
type bedrockRefusedBetas struct {
	mu     sync.Mutex
	values map[string]bool
}

func (r *bedrockRefusedBetas) has(beta string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.values[beta]
}

// learn adds the betas a refusal names and says whether any was new.
func (r *bedrockRefusedBetas) learn(betas []string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.values == nil {
		r.values = make(map[string]bool)
	}
	added := false
	for _, beta := range betas {
		if !r.values[beta] {
			r.values[beta] = true
			added = true
			lg().Info("Bedrock refused an anthropic-beta value: leaving it out of Bedrock requests", "beta", beta)
		}
	}
	return added
}

var bedrockBetaRefusal = regexp.MustCompile("Unexpected value\\(s\\) (.*) for the `anthropic-beta` header")
var bedrockBacktick = regexp.MustCompile("`([A-Za-z0-9._-]+)`")

// refusedBetas reads the betas a Bedrock 400 names, nil when the answer is something else.
func refusedBetas(status int, body []byte) []string {
	if status != http.StatusBadRequest {
		return nil
	}
	match := bedrockBetaRefusal.FindSubmatch(body)
	if match == nil {
		return nil
	}
	var betas []string
	for _, m := range bedrockBacktick.FindAllSubmatch(match[1], -1) {
		betas = append(betas, string(m[1]))
	}
	return betas
}

func (t *bedrockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := t.readBody(req)
	if err != nil {
		return nil, err
	}
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	// At most one resend for each kind of refusal Bedrock gives before it starts work.
	resentBetas, resentThinking := false, false
	for {
		out, err := t.rewrite(req, body)
		if err != nil {
			return nil, err
		}
		resp, err := next.RoundTrip(out)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			return resp, err
		}
		answer := peekAnswer(resp)
		refused := refusedBetas(resp.StatusCode, answer)
		t.refused.learn(refused)
		switch {
		// Decided by what this request sent, not by what is new to the shared set: concurrent requests refused for
		// the same beta each resend.
		case !resentBetas && sentAny(out, refused):
			_ = resp.Body.Close()
			resentBetas = true
		case !resentThinking && bedrockSignatureRefusal(answer):
			stripped, changed := withoutThinkingBlocks(body)
			if !changed {
				return resp, nil
			}
			_ = resp.Body.Close()
			body, resentThinking = stripped, true
			lg().Info("Bedrock refused a thinking block's signature: sending the request again without earlier thinking")
		default:
			return resp, nil
		}
	}
}

// peekAnswer reads the start of a refusal to match it, decoded when it came gzipped, and leaves the response's
// body whole for the caller (what was read, then the rest).
func peekAnswer(resp *http.Response) []byte {
	head, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	rest := resp.Body
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), rest), rest}
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		if zr, err := gzip.NewReader(bytes.NewReader(head)); err == nil {
			decoded, _ := io.ReadAll(io.LimitReader(zr, 256<<10))
			return decoded
		}
	}
	return head
}

// sentAny says whether out carried any of betas.
func sentAny(out *http.Request, betas []string) bool {
	for _, value := range out.Header.Values("Anthropic-Beta") {
		for _, sent := range strings.Split(value, ",") {
			for _, beta := range betas {
				if strings.TrimSpace(sent) == beta {
					return true
				}
			}
		}
	}
	return false
}

// bedrockSignatureRefusal: Bedrock cannot verify a thinking block signed elsewhere (a conversation that began on a
// subscription), and says "Invalid `signature` in `thinking` block".
func bedrockSignatureRefusal(answer []byte) bool {
	return bytes.Contains(answer, []byte("Invalid `signature` in `thinking` block"))
}

// withoutThinkingBlocks removes thinking and redacted_thinking blocks from the assistant turns: the reasoning
// behind earlier answers, which the API drops by itself when it cannot use it. The rest of the request is kept.
func withoutThinkingBlocks(body []byte) ([]byte, bool) {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return body, false
	}
	changed := false
	out := body
	for i, message := range messages.Array() {
		content := message.Get("content")
		if message.Get("role").String() != "assistant" || !content.IsArray() {
			continue
		}
		kept := make([]string, 0, len(content.Array()))
		for _, block := range content.Array() {
			if kind := block.Get("type").String(); kind == "thinking" || kind == "redacted_thinking" {
				changed = true
				continue
			}
			kept = append(kept, block.Raw)
		}
		if len(kept) == len(content.Array()) {
			continue
		}
		updated, err := sjson.SetRawBytes(out, "messages."+strconv.Itoa(i)+".content", []byte("["+strings.Join(kept, ",")+"]"))
		if err != nil {
			return body, false
		}
		out = updated
	}
	return out, changed
}

// bedrockMaxBody bounds the request read to sign it (SigV4 hashes the body); Anthropic's own limit is 32 MB.
const bedrockMaxBody = 64 << 20

func (t *bedrockTransport) readBody(req *http.Request) ([]byte, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("bedrock: no request")
	}
	if req.Body == nil {
		return nil, nil
	}
	defer func() { _ = req.Body.Close() }()
	read, err := io.ReadAll(io.LimitReader(req.Body, bedrockMaxBody+1))
	if err != nil {
		return nil, errors.New("bedrock: cannot read the request")
	}
	if len(read) > bedrockMaxBody {
		return nil, errors.New("bedrock: request too large")
	}
	return read, nil
}

func (t *bedrockTransport) rewrite(req *http.Request, body []byte) (*http.Request, error) {
	path := req.URL.Path
	if path != "/v1/messages" && path != "/v1/messages/count_tokens" {
		return nil, errors.New("bedrock: only the Messages API is served")
	}
	if model := gjson.GetBytes(body, "model"); model.Exists() && model.Type == gjson.String {
		if renamed := bedrockModel(model.String()); renamed != model.String() {
			updated, err := sjson.SetBytes(body, "model", renamed)
			if err != nil {
				return nil, errors.New("bedrock: cannot name the model")
			}
			body = updated
		}
	}
	target, err := url.Parse(bedrockBaseURL(t.region) + path)
	if err != nil {
		return nil, errors.New("bedrock: bad region")
	}
	target.RawQuery = req.URL.RawQuery
	out := req.Clone(req.Context())
	out.URL = target
	out.Host = target.Host
	out.Header.Del("Authorization")
	out.Header.Del("X-Api-Key")
	// Only an encoding this transport can read, so a refusal can be matched (peekAnswer); the body is passed on as
	// it came, with its Content-Encoding.
	if ae := strings.TrimSpace(out.Header.Get("Accept-Encoding")); ae != "" && !strings.EqualFold(ae, "identity") {
		out.Header.Set("Accept-Encoding", "gzip")
	}
	var betas []string
	for _, value := range out.Header.Values("Anthropic-Beta") {
		for _, beta := range strings.Split(value, ",") {
			if beta = strings.TrimSpace(beta); beta != "" && !t.refused.has(beta) {
				betas = append(betas, beta)
			}
		}
	}
	out.Header.Del("Anthropic-Beta")
	if len(betas) > 0 {
		out.Header.Set("Anthropic-Beta", strings.Join(betas, ","))
	}
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	out.ContentLength = int64(len(body))
	out.Header.Del("Content-Length")
	value, err := t.creds.Get()
	if err != nil || value.AccessKeyID == "" || value.SecretAccessKey == "" {
		return nil, errors.New("bedrock: no AWS credentials")
	}
	now := time.Now
	if t.now != nil {
		now = t.now
	}
	signAWSV4(out, body, value, t.region, bedrockService, now())
	return out, nil
}

// signAWSV4 signs req with AWS Signature Version 4 (header form): the host and every x-amz-* header are signed.
// It sets X-Amz-Date, X-Amz-Security-Token for temporary credentials, and Authorization.
func signAWSV4(req *http.Request, body []byte, creds credentials.Value, region, service string, at time.Time) {
	amzDate := at.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	} else {
		req.Header.Del("X-Amz-Security-Token")
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": strings.TrimSpace(host)}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") {
			trimmed := make([]string, len(values))
			for i, v := range values {
				trimmed[i] = strings.Join(strings.Fields(v), " ")
			}
			headers[lower] = strings.Join(trimmed, ",")
		}
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name + ":" + headers[name] + "\n")
	}
	signedHeaders := strings.Join(names, ";")
	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	payload := sha256.Sum256(body)
	canonical := strings.Join([]string{
		req.Method, uri, awsCanonicalQuery(req.URL.Query()), canonicalHeaders.String(), signedHeaders,
		hex.EncodeToString(payload[:]),
	}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])
	key := awsHMAC([]byte("AWS4"+creds.SecretAccessKey), day)
	key = awsHMAC(key, region)
	key = awsHMAC(key, service)
	key = awsHMAC(key, "aws4_request")
	signature := hex.EncodeToString(awsHMAC(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func awsHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsCanonicalQuery(values url.Values) string {
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vs := append([]string(nil), values[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, escape(k)+"="+escape(v))
		}
	}
	return strings.Join(parts, "&")
}

// bedrockExecutor sends the requests of the Bedrock backup's auth through bedrockTransport; every other auth's
// requests pass through untouched.
type bedrockExecutor struct {
	coreauth.ProviderExecutor
	authID    string
	transport func(next http.RoundTripper) http.RoundTripper
}

func withBedrockBackup(executor coreauth.ProviderExecutor, authID, region string, creds awsCredentialSource) coreauth.ProviderExecutor {
	if executor == nil || authID == "" {
		return executor
	}
	refused := &bedrockRefusedBetas{}
	return &bedrockExecutor{ProviderExecutor: executor, authID: authID, transport: func(next http.RoundTripper) http.RoundTripper {
		return &bedrockTransport{next: next, region: region, creds: creds, refused: refused}
	}}
}

func (e *bedrockExecutor) context(ctx context.Context, auth *coreauth.Auth) context.Context {
	if auth == nil || auth.ID != e.authID {
		return ctx
	}
	return httptransport.WithDecorator(ctx, e.transport)
}

func (e *bedrockExecutor) Execute(ctx context.Context, auth *coreauth.Auth, req coreexecutor.Request, opts coreexecutor.Options) (coreexecutor.Response, error) {
	return e.ProviderExecutor.Execute(e.context(ctx, auth), auth, req, opts)
}

func (e *bedrockExecutor) ExecuteStream(ctx context.Context, auth *coreauth.Auth, req coreexecutor.Request, opts coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	return e.ProviderExecutor.ExecuteStream(e.context(ctx, auth), auth, req, opts)
}

func (e *bedrockExecutor) CountTokens(ctx context.Context, auth *coreauth.Auth, req coreexecutor.Request, opts coreexecutor.Options) (coreexecutor.Response, error) {
	return e.ProviderExecutor.CountTokens(e.context(ctx, auth), auth, req, opts)
}

// newBedrockCheck is the Bedrock backup's health check and model check in one: a token count for the model
// (free, and authorized like a request). 200: served; 404: reachable, that model not served; 401/403: refused.
func newBedrockCheck(region string, creds awsCredentialSource, client *http.Client) func(ctx context.Context, model string) (served, reachable, conclusive bool, why string) {
	transport := &bedrockTransport{next: client.Transport, region: region, creds: creds}
	signed := &http.Client{Transport: transport, Timeout: client.Timeout}
	return func(ctx context.Context, model string) (bool, bool, bool, string) {
		body, _ := sjson.SetBytes([]byte(`{"messages":[{"role":"user","content":"ping"}]}`), "model", model)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages/count_tokens", bytes.NewReader(body))
		if err != nil {
			return false, false, false, "could not build the check"
		}
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("content-type", "application/json")
		resp, err := signed.Do(req)
		if err != nil {
			if strings.Contains(err.Error(), "no AWS credentials") {
				return false, false, true, "no AWS credentials"
			}
			return false, false, false, "the check did not reach Bedrock"
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		switch resp.StatusCode {
		case http.StatusOK:
			return true, true, true, "a token count was answered"
		case http.StatusNotFound:
			return false, true, true, "Bedrock does not serve this model"
		case http.StatusUnauthorized, http.StatusForbidden:
			return false, false, true, "Bedrock refused the AWS credentials (HTTP " + http.StatusText(resp.StatusCode) + ")"
		}
		return false, false, false, "inconclusive (HTTP " + http.StatusText(resp.StatusCode) + ")"
	}
}

// bedrockCheckModels are checked at start, so the first requests after every subscription runs out need not wait
// for a check; any other model is checked the first time a request names it.
var bedrockCheckModels = []string{
	"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5", "claude-haiku-5-5",
	"claude-haiku-4-5", "claude-fable-5-2", "claude-opus-4-8",
}

// bedrockMaxModels bounds the models kept for the hourly sweep: clients name what they like.
const bedrockMaxModels = 64

// bedrockModelRecheck: how often each model's answer is read again (Bedrock adds models).
const bedrockModelRecheck = time.Hour

type bedrockCheckFunc func(ctx context.Context, model string) (served, reachable, conclusive bool, why string)

// startBedrockChecks keeps the Bedrock backup's health and its served models: every model in
// bedrockCheckModels at start and every bedrockModelRecheck, a model queued by a request at once, and the health
// (whether Bedrock takes the credentials at all) from each conclusive answer, read again every
// backendBackupCheckInterval with the first model.
func startBedrockChecks(ctx context.Context, s *backendSeriesSelector, authID string, check bedrockCheckFunc, queue <-chan string, ticks <-chan time.Time) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		health := bedrockCheckModels[0]
		// Health comes from the first model alone. For another model, served or not comes from its own answer (200
		// or 404); a 401/403 counts as not served only while the first model is answered (Bedrock can deny access
		// per model). While the credentials themselves are refused the model stays unknown, so the next request for
		// it queues another check.
		run := func(model string) {
			served, reachable, conclusive, why := check(ctx, model)
			if !conclusive || ctx.Err() != nil {
				s.setBackupModelInconclusive(authID, model)
				return
			}
			if model == health {
				s.setBackupHealth(authID, reachable, why)
			}
			switch {
			case reachable:
				s.setBackupModel(authID, model, served, why)
			case model != health && s.backupHealthy(authID):
				s.setBackupModel(authID, model, false, why)
			default:
				s.setBackupModelInconclusive(authID, model)
			}
		}
		// The defaults, then every model a request named that is still kept (queueModelCheckLocked bounds them).
		sweep := func() {
			for _, model := range s.backupModelNames(authID, bedrockCheckModels) {
				run(model)
			}
		}
		sweep()
		if ticks == nil {
			ticks = jitteredTicks(ctx, backendBackupCheckInterval, backendPollJitterFraction)
		}
		lastAll := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case model := <-queue:
				run(model)
			case _, open := <-ticks:
				if !open {
					return
				}
				if time.Since(lastAll) >= bedrockModelRecheck {
					lastAll = time.Now()
					sweep()
					continue
				}
				run(health)
			}
		}
	}()
	return done
}

func slicesContains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}
