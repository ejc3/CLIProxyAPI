package clawmaster

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

// Two credit keys (renewing on the 20th and the 5th), Bedrock, then the paid key; now is 2026-10-03.
func backupTiersTestSelector(t *testing.T) (*backendSeriesSelector, []*coreauth.Auth) {
	t.Helper()
	selector, _, reset := backendAPIBackupTestSelector(t)
	backups, err := backendBackups([]BackendBackup{
		{Name: "late", APIKey: "sk-ant-late", RenewsDay: 20},
		{Name: "bedrock", BedrockRegion: "us-east-1"},
		{Name: "soon", APIKey: "sk-ant-soon", RenewsDay: 5},
	}, "sk-ant-paid")
	if err != nil {
		t.Fatal(err)
	}
	selector.backupIDs = []string{"credit-late", "bedrock", "credit-soon", "api-backup"}
	selector.backupStates = map[string]*backupState{}
	for i, id := range selector.backupIDs {
		selector.backupStates[id] = &backupState{BackendBackup: backups[i]}
	}
	selector.modelChecks = make(chan string, 4)
	exhaustByAnthropic(selector, "subscription-a", reset)
	exhaustByAnthropic(selector, "subscription-b", reset.Add(time.Hour))
	auths := []*coreauth.Auth{backendSeriesTestAuth("subscription-a", "claude"), backendSeriesTestAuth("subscription-b", "claude")}
	for _, id := range selector.backupIDs {
		auths = append(auths, backendSeriesTestAuth(id, "claude"))
	}
	return selector, auths
}

// requireAPICallerPick: a request on the apps' API endpoint picks wantID.
func requireAPICallerPick(t *testing.T, selector *backendSeriesSelector, opts coreexecutor.Options, auths []*coreauth.Auth, wantID string) {
	t.Helper()
	ctx := withAPICaller(withBackendAttempt(t.Context()))
	auth, err := selector.Pick(ctx, "mixed", backendAuthSelectionModel, opts, auths)
	if err != nil || auth == nil || auth.ID != wantID {
		t.Fatalf("Pick() = %v, %v, want %q", authID(auth), err, wantID)
	}
	commitBackendRouteAttempt(ctx, auth.ID)
	releaseBackendRouteAttempt(ctx)
}

func authID(auth *coreauth.Auth) string {
	if auth == nil {
		return "<nil>"
	}
	return auth.ID
}

// An app's request: the credits that renew first are spent first, then the other credits, then Bedrock for a
// model it serves, then the paid key.
func TestBackupsGoCreditsBySoonestRenewalThenBedrockThenPaid(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	selector.setBackupModel("bedrock", "claude-test", true, "test")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("one", false), auths, "credit-soon")
	selector.setBackupHealth("credit-soon", false, "credit balance too low")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("two", false), auths, "credit-late")
	selector.noteBackupUpstream("credit-late", &backendUpstreamError{status: 400, body: []byte(creditRefusal)})
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("three", false), auths, "bedrock")
	selector.setBackupHealth("bedrock", false, "Bedrock refused the AWS credentials")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("four", false), auths, "api-backup")
	selector.setBackupHealth("api-backup", false, "credit balance too low")
	auth, err := selector.Pick(withAPICaller(withBackendAttempt(t.Context())), "mixed", backendAuthSelectionModel, backendAPIBackupTestOptions("five", false), auths)
	var refusal *backendRefusalError
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalQuota {
		t.Fatalf("Pick() = %#v, %v; want the weekly-limit refusal once every backup is out", auth, err)
	}
	selector.mu.Lock()
	state := selector.backupStateLocked()
	selector.mu.Unlock()
	if want := "api-soon=unavailable,api-late=unavailable,bedrock=unavailable,api-backup=unavailable"; state != want {
		t.Fatalf("backup state %q, want %q", state, want)
	}
}

// Bedrock takes only a model it was checked to serve. A model not checked yet is queued for a check and skipped
// this once; one it does not serve goes on to the paid key.
func TestBedrockTakesOnlyModelsItServes(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	for _, id := range []string{"credit-soon", "credit-late"} {
		selector.setBackupHealth(id, false, "credit balance too low")
	}
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("unknown", false), auths, "api-backup")
	select {
	case model := <-selector.modelChecks:
		if model != "claude-test" {
			t.Fatalf("queued %q for a check", model)
		}
	default:
		t.Fatal("a model Bedrock was not checked for was not queued")
	}
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("still-unknown", false), auths, "api-backup")
	if len(selector.modelChecks) != 0 {
		t.Fatal("a model already queued was queued again")
	}
	selector.setBackupModel("bedrock", "claude-test", false, "Bedrock does not serve this model")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("not-served", false), auths, "api-backup")
	selector.setBackupModel("bedrock", "claude-test", true, "a token count was answered")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("served", false), auths, "bedrock")
}

// An app's requests move to the next backup when one runs out, and never to a subscription, even one with capacity.
func TestAPICallersMoveBetweenBackupsAndNeverToASubscription(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	opts := backendAPIBackupTestOptions("moving", false)
	requireAPICallerPick(t, selector, opts, auths, "credit-soon")
	selector.setBackupHealth("credit-soon", false, "credit balance too low")
	requireAPICallerPick(t, selector, opts, auths, "credit-late")
	selector.mu.Lock()
	reason := selector.switchReasonLocked("credit-soon", "credit-late")
	selector.mu.Unlock()
	if reason != "backup_unavailable" {
		t.Fatalf("switch reason %q", reason)
	}
	liftRejection(selector, "subscription-a")
	requireAPICallerPick(t, selector, opts, auths, "credit-late")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("", false), auths, "credit-late")
	// An app's served requests are counted with the pool's: picks and backup requests.
	selector.mu.Lock()
	backup := selector.statsLocked().backup
	selector.mu.Unlock()
	if backup != 4 {
		t.Fatalf("backup requests %d, want the app's 4", backup)
	}
}

func TestNextRenewal(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		now  string
		day  int
		want string
	}{
		{"2026-10-03T12:00:00Z", 5, "2026-10-05T00:00:00Z"},
		{"2026-10-05T00:00:00Z", 5, "2026-11-05T00:00:00Z"},
		{"2026-10-20T08:00:00Z", 5, "2026-11-05T00:00:00Z"},
		{"2027-02-10T00:00:00Z", 31, "2027-02-28T00:00:00Z"},
		{"2026-12-31T01:00:00Z", 31, "2027-01-31T00:00:00Z"},
	} {
		if got := nextRenewal(at(c.now), c.day); !got.Equal(at(c.want)) {
			t.Fatalf("nextRenewal(%s, %d) = %s, want %s", c.now, c.day, got, c.want)
		}
	}
}

func TestBackendBackupsRefusesBadConfigurations(t *testing.T) {
	for name, backups := range map[string][]BackendBackup{
		"no name":         {{APIKey: "sk-a"}},
		"same name":       {{Name: "a", APIKey: "sk-a"}, {Name: "a", APIKey: "sk-b"}},
		"same key":        {{Name: "a", APIKey: "sk-a"}, {Name: "b", APIKey: "sk-a"}},
		"no key":          {{Name: "a"}},
		"bad key":         {{Name: "a", APIKey: "sk a"}},
		"bad day":         {{Name: "a", APIKey: "sk-a", RenewsDay: 32}},
		"bad region":      {{Name: "b", BedrockRegion: "us-east-1.evil.example/"}},
		"two Bedrocks":    {{Name: "b", BedrockRegion: "us-east-1"}, {Name: "c", BedrockRegion: "us-west-2"}},
		"Bedrock and key": {{Name: "b", BedrockRegion: "us-east-1", APIKey: "sk-a"}},
		"paid key reused": {{Name: "a", APIKey: "sk-paid"}},
	} {
		if _, err := backendBackups(backups, "sk-paid"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	got, err := backendBackups([]BackendBackup{{Name: "a", APIKey: "sk-a", RenewsDay: 3}, {Name: "bedrock", BedrockRegion: "us-east-1"}}, "sk-paid")
	if err != nil || len(got) != 3 || got[2].Name != "backup" || got[2].APIKey != "sk-paid" {
		t.Fatalf("backendBackups = %+v, %v", got, err)
	}
}

// Only the Bedrock auth's requests go through bedrockTransport.
func TestBedrockExecutorSignsOnlyItsOwnAuth(t *testing.T) {
	var decorated []string
	inner := &decoratorProbe{seen: &decorated}
	ex := withBedrockBackup(inner, "bedrock", "us-east-1", staticAWS{})
	for _, id := range []string{"subscription-a", "bedrock"} {
		_, _ = ex.Execute(context.Background(), &coreauth.Auth{ID: id}, coreexecutor.Request{}, coreexecutor.Options{})
	}
	if len(decorated) != 1 || decorated[0] != "bedrock" {
		t.Fatalf("decorated %v, want only bedrock", decorated)
	}
}

type decoratorProbe struct {
	coreauth.ProviderExecutor
	seen *[]string
}

func (p *decoratorProbe) Execute(ctx context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	client := httptransport.Decorate(ctx, &http.Client{})
	if _, ok := client.Transport.(*bedrockTransport); ok {
		*p.seen = append(*p.seen, auth.ID)
	}
	return coreexecutor.Response{}, nil
}

// A backup the core has cooled down (a 429 or a 5xx) is passed over for the next one, not allowed to block the rest.
func TestACooledBackupFallsThroughToTheNext(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	for _, auth := range auths {
		if auth.ID == "credit-soon" {
			auth.Unavailable = true
			auth.NextRetryAfter = time.Now().Add(time.Hour)
			auth.Quota = coreauth.QuotaState{Exceeded: true, NextRecoverAt: time.Now().Add(time.Hour)}
		}
	}
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("cooled", false), auths, "credit-late")
	// One missing from the core's list is passed over too.
	var without []*coreauth.Auth
	for _, auth := range auths {
		if auth.ID != "credit-soon" && auth.ID != "credit-late" {
			without = append(without, auth)
		}
	}
	selector.setBackupModel("bedrock", "claude-test", true, "test")
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("missing", false), without, "bedrock")
}

// Health comes from the first model checked; another model refused is only that model not served.
func TestABedrockRefusalForOneModelIsThatModelOnly(t *testing.T) {
	selector, _ := backupTiersTestSelector(t)
	ctx, cancel := context.WithCancel(t.Context())
	checked := make(chan string, len(bedrockCheckModels))
	done := startBedrockChecks(ctx, selector, "bedrock", func(_ context.Context, model string) (bool, bool, bool, string) {
		defer func() { checked <- model }()
		if model == "claude-opus-4-8" {
			return false, false, true, "Bedrock refused the AWS credentials (HTTP Forbidden)"
		}
		return model == "claude-opus-5-5", true, true, "test"
	}, nil, make(chan time.Time))
	for range bedrockCheckModels {
		<-checked
	}
	cancel()
	<-done
	selector.mu.Lock()
	defer selector.mu.Unlock()
	state := selector.backupLocked("bedrock")
	if served, known := state.models["claude-opus-4-8"]; state.unavailable || !state.models["claude-opus-5-5"] || !known || served {
		t.Fatalf("unavailable=%v models=%v; want opus-4-8 recorded not served", state.unavailable, state.models)
	}
}

// A sweep while the credentials are refused leaves the models unknown, not "not served": the next request for one
// queues its check again.
func TestACredentialFailureDuringASweepLeavesModelsUnknown(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	ctx, cancel := context.WithCancel(t.Context())
	checked := make(chan string, len(bedrockCheckModels))
	done := startBedrockChecks(ctx, selector, "bedrock", func(_ context.Context, model string) (bool, bool, bool, string) {
		defer func() { checked <- model }()
		return false, false, true, "no AWS credentials"
	}, nil, make(chan time.Time))
	for range bedrockCheckModels {
		<-checked
	}
	cancel()
	<-done
	selector.mu.Lock()
	state := selector.backupLocked("bedrock")
	unavailable, models := state.unavailable, len(state.models)
	selector.mu.Unlock()
	if !unavailable || models != 0 {
		t.Fatalf("unavailable=%v, %d models recorded", unavailable, models)
	}
	selector.setBackupHealth("bedrock", true, "credentials back")
	for _, id := range []string{"credit-soon", "credit-late"} {
		selector.setBackupHealth(id, false, "credit balance too low")
	}
	requireAPICallerPick(t, selector, backendAPIBackupTestOptions("after", false), auths, "api-backup")
	if len(selector.modelChecks) != 1 {
		t.Fatal("a request for a model left unknown did not queue its check")
	}
}

// Once full, the names that are not served (and not defaults) are forgotten so a new model can still be checked.
func TestTheBedrockModelListMakesRoomForNewModels(t *testing.T) {
	selector, _ := backupTiersTestSelector(t)
	for i := 0; i < bedrockMaxModels; i++ {
		selector.setBackupModel("bedrock", fmt.Sprintf("client-name-%d", i), false, "test")
	}
	selector.setBackupModel("bedrock", "claude-opus-5-5", true, "test")
	selector.mu.Lock()
	defer selector.mu.Unlock()
	state := selector.backupLocked("bedrock")
	selector.queueModelCheckLocked(state, "claude-new-model")
	if len(selector.modelChecks) != 1 || !state.models["claude-opus-5-5"] {
		t.Fatalf("queued %d, models %d", len(selector.modelChecks), len(state.models))
	}
}

func TestInteractiveClaudeCodeIsToldApartByItsEntrypoint(t *testing.T) {
	for ua, want := range map[string]bool{
		"claude-cli/2.1.332 (external, cli)":           true,
		"claude-cli/2.1.332 (external, claude-vscode)": true,
		"claude-cli/2.1.332 (external, sdk-cli)":       false,
		"claude-cli/2.1.332 (external, sdk-ts)":        false,
		"claude-cli/2.1.332 (external, sdk-py, x)":     false,
		"Anthropic/Python 0.70.0":                      false,
		"":                                             false,
	} {
		if got := interactiveClaudeCode(http.Header{"User-Agent": {ua}}); got != want {
			t.Fatalf("%q: %v, want %v", ua, got, want)
		}
	}
}

// Claude Code through the proxy never goes to the credit keys or Bedrock, whatever its entrypoint: only the paid key.
// An app on the API endpoint does, and interactive Claude Code pointed at that endpoint is refused.
func TestCreditsAndBedrockAreForTheAPIEndpointOnly(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	selector.setBackupModel("bedrock", "claude-test", true, "test")
	withAgent := func(session, ua string) coreexecutor.Options {
		opts := backendAPIBackupTestOptions(session, false)
		opts.Headers.Set("User-Agent", ua)
		return opts
	}
	requireBackendAPIBackupPick(t, selector, withAgent("cc", "claude-cli/2.1.332 (external, cli)"), auths, "api-backup")
	requireBackendAPIBackupPick(t, selector, withAgent("sdk", "claude-cli/2.1.332 (external, sdk-cli)"), auths, "api-backup")
	requireBackendAPIBackupPick(t, selector, withAgent("app", "Anthropic/Python 0.70.0"), auths, "api-backup")
	requireAPICallerPick(t, selector, withAgent("app2", "Anthropic/Python 0.70.0"), auths, "credit-soon")
	requireAPICallerPick(t, selector, withAgent("sdk2", "claude-cli/2.1.332 (external, sdk-cli)"), auths, "credit-soon")
	auth, err := selector.Pick(withAPICaller(withBackendAttempt(t.Context())), "mixed", backendAuthSelectionModel, withAgent("cc-on-api", "claude-cli/2.1.332 (external, cli)"), auths)
	var refusal *backendRefusalError
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalInvalid {
		t.Fatalf("Pick() = %v, %v; interactive Claude Code on the API endpoint must be refused", authID(auth), err)
	}
	selector.setBackupHealth("api-backup", false, "credit balance too low")
	auth, err = selector.Pick(withBackendAttempt(t.Context()), "mixed", backendAuthSelectionModel, withAgent("sdk3", "claude-cli/2.1.332 (external, sdk-cli)"), auths)
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalQuota {
		t.Fatalf("Pick() = %v, %v; Claude Code through the proxy must wait, not use credits or Bedrock", authID(auth), err)
	}
}

// A conversation bound to a credit key (by an older server, which let headless Claude Code use them) is refused
// through the proxy, not continued on the credits.
func TestClaudeCodeNeverContinuesOnCredits(t *testing.T) {
	selector, auths := backupTiersTestSelector(t)
	ctx := withBackendAttempt(t.Context())
	opts := backendAPIBackupTestOptions("resumed", true)
	sessionID, _ := backendSeriesSessionIDs(opts)
	selector.mu.Lock()
	_, err := selector.bindSessionLocked(ctx, sessionID, backendSeriesAuthByID(auths, "claude", "credit-soon"))
	selector.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	commitBackendRouteAttempt(ctx, "credit-soon")
	releaseBackendRouteAttempt(ctx)
	auth, err := selector.Pick(withBackendAttempt(t.Context()), "mixed", backendAuthSelectionModel, opts, auths)
	var refusal *backendRefusalError
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalInvalid || !strings.Contains(err.Error(), "apps' API endpoint only") {
		t.Fatalf("Pick() = %v, %v; want a 400 refusal: the conversation cannot continue here", authID(auth), err)
	}
}

// An app never falls back to a subscription with capacity: with every backup out it gets its own refusal, which is
// neither the pool's refusal line (the NoAccountAvailable alarm) nor counted in the routing summary.
func TestAnAppWithEveryBackupOutIsRefusedApartFromThePool(t *testing.T) {
	logs := captureLogs(t, "info")
	selector, auths := backupTiersTestSelector(t)
	liftRejection(selector, "subscription-a")
	for _, id := range selector.backupIDs {
		selector.setBackupHealth(id, false, "credit balance too low")
	}
	auth, err := selector.Pick(withAPICaller(withBackendAttempt(t.Context())), "mixed", backendAuthSelectionModel, backendAPIBackupTestOptions("app", false), auths)
	var refusal *backendRefusalError
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalQuota || !refusal.apiCaller {
		t.Fatalf("Pick() = %v, %v; want the app's own quota refusal", authID(auth), err)
	}
	selector.mu.Lock()
	refusals := selector.statsLocked().refusals
	selector.mu.Unlock()
	if refusals != 0 || strings.Contains(logs.String(), "no inference account could be chosen") || !strings.Contains(logs.String(), "an app's request was refused") {
		t.Fatalf("refusals=%d logs=%s", refusals, logs.String())
	}
	// Healthy backups the core left out of its list (cooled down) end the same way, not in a retryable 529.
	for _, id := range selector.backupIDs {
		selector.setBackupHealth(id, true, "test")
	}
	selector.setBackupModel("bedrock", "claude-test", true, "test")
	auth, err = selector.Pick(withAPICaller(withBackendAttempt(t.Context())), "mixed", backendAuthSelectionModel, backendAPIBackupTestOptions("app2", false), auths[:2])
	if auth != nil || !errors.As(err, &refusal) || refusal.kind != backendRefusalQuota || !refusal.apiCaller {
		t.Fatalf("Pick() = %v, %v; want the app's own quota refusal", authID(auth), err)
	}
}
