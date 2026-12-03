package clawmaster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// An API-key backup is used only while it can pay. Every subscription out of quota hands work to it, and an
// organization with no credit answers every request with 400 "Your credit balance is too low": on 2026-10-10 that
// failed 30 requests that would otherwise have waited for a reset. So the backup's health is checked the way the
// subscriptions' quotas are polled:
//
//   - at start and every backendBackupCheckInterval, a token count (free: it is not billed, and an organization with
//     no credit is refused there as well; a model list is not, so it would prove nothing);
//   - and at once when a real request to the backup is refused for credit.
//
// While it is unavailable the pool behaves as if it had no backup: the session gets Anthropic's own weekly-limit 429
// with retry-after at the earliest reset, and waits, instead of an error. The next check that passes brings it back.
const backendBackupCheckInterval = 5 * time.Minute

var backendBackupCheckBaseURL = "https://api.anthropic.com"

// backendBackupCheckModel is only used to count tokens; a model the organization cannot use is still proof the key
// works and is not out of credit (see newBackupCreditCheck).
const backendBackupCheckModel = "claude-haiku-4-5"

type backupCheckFunc func(ctx context.Context) (available, conclusive bool, why string)

func backendCreditExhausted(record *backendUpstreamError) bool {
	if record == nil || record.status != http.StatusBadRequest {
		return false
	}
	_, message, ok := record.anthropicError()
	return ok && strings.Contains(strings.ToLower(message), "credit balance")
}

// BackendBackup is a place self-contained work goes once every subscription is out. The backups are tried in
// order (backupOrderLocked): the API keys with monthly credits, soonest renewal first, since what a renewal finds
// unspent is lost; then Claude in Amazon Bedrock; then any other API key (the paid one).
type BackendBackup struct {
	// Name is how logs and metrics show it (the profile label is "api-<name>", or "bedrock").
	Name string
	// APIKey is an Anthropic API key: an organization's monthly API credits, or a paid key. Empty for Bedrock.
	APIKey string
	// RenewsDay is the day of the month a credit key's credits renew (1 to 31; a shorter month renews on its last
	// day); 0 for a key with no monthly credits.
	RenewsDay int
	// BedrockRegion makes this backup Claude in Amazon Bedrock (bedrock-mantle) in that region, signed with the
	// environment's or the instance's AWS credentials.
	BedrockRegion string
}

func (b BackendBackup) bedrock() bool { return b.BedrockRegion != "" }

// inferenceOnly: the credit keys and Bedrock serve API callers only (isAPICaller: the apps' Messages API listener),
// never Claude Code through the proxy. API credits cover the API and the Agent SDK, not Claude Code; Claude Code keeps
// the subscriptions and the paid key.
func (b BackendBackup) inferenceOnly() bool { return b.RenewsDay > 0 || b.bedrock() }

// claudeCodeEntrypoint reads the entrypoint from Claude Code's User-Agent, "claude-cli/2.1.332 (external, cli)".
var claudeCodeEntrypoint = regexp.MustCompile(`^claude-cli/\S+ \(external, ([^,)]+)`)

// interactiveClaudeCode: the request comes from Claude Code as a person uses it (entrypoint cli, an IDE, the desktop
// app), not from an SDK running it (sdk-ts, sdk-py, sdk-cli for `claude -p`) or any other API caller. Claude Code's
// other headless entrypoints (claude-code-github-action, mcp, remote) count as Claude Code too: the credits' terms
// count the GitHub Action as Claude Code usage. The apps' API endpoint refuses it (pickForAPICallerLocked), so the
// endpoint cannot run Claude Code on the credits. Limits: the entrypoint is what the client says. An interactive
// claude started inside an SDK run inherits its sdk-* entrypoint, and a caller that sends no Claude Code User-Agent
// counts as an app.
func interactiveClaudeCode(headers http.Header) bool {
	match := claudeCodeEntrypoint.FindStringSubmatch(headers.Get("User-Agent"))
	return match != nil && !strings.HasPrefix(strings.TrimSpace(match[1]), "sdk-")
}

// backendBackups checks the configured backups and adds the paid key last. Names are unique (they label logs and
// metrics), keys are HTTP credentials, and there is at most one Bedrock backup.
func backendBackups(configured []BackendBackup, paidKey string) ([]BackendBackup, error) {
	backups := make([]BackendBackup, 0, len(configured)+1)
	names := make(map[string]bool, len(configured)+1)
	keys := make(map[string]bool, len(configured)+1)
	bedrock := false
	add := func(b BackendBackup) error {
		b.Name, b.APIKey, b.BedrockRegion = strings.TrimSpace(b.Name), strings.TrimSpace(b.APIKey), strings.TrimSpace(b.BedrockRegion)
		if !validBackupName(b.Name) {
			return errors.New("each backup needs a name of letters, digits, '-' or '_' (at most 40)")
		}
		if names[b.Name] {
			return errors.New("backup names must be distinct")
		}
		names[b.Name] = true
		if b.RenewsDay < 0 || b.RenewsDay > 31 {
			return errors.New("a credit key's renewal day must be 1 to 31")
		}
		if b.bedrock() {
			if b.APIKey != "" || b.RenewsDay != 0 {
				return errors.New("the Bedrock backup takes a region only")
			}
			if !validBedrockRegion(b.BedrockRegion) {
				return errors.New("the Bedrock backup needs an AWS region name")
			}
			if bedrock {
				return errors.New("at most one Bedrock backup")
			}
			bedrock = true
			backups = append(backups, b)
			return nil
		}
		if b.APIKey == "" {
			return errors.New("each API-key backup needs a key")
		}
		for _, char := range b.APIKey {
			if char <= ' ' || char >= 127 {
				return errors.New("API-key backup must be a nonempty HTTP credential")
			}
		}
		if keys[b.APIKey] {
			return errors.New("each API-key backup needs its own key")
		}
		keys[b.APIKey] = true
		backups = append(backups, b)
		return nil
	}
	for _, b := range configured {
		if err := add(b); err != nil {
			return nil, err
		}
	}
	if paidKey = strings.TrimSpace(paidKey); paidKey != "" {
		if err := add(BackendBackup{Name: "backup", APIKey: paidKey}); err != nil {
			return nil, err
		}
	}
	return backups, nil
}

func validBackupName(name string) bool {
	if name == "" || len(name) > 40 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// backupState is one backup's health, unknown (usable) until its first check.
type backupState struct {
	BackendBackup
	checked     bool
	unavailable bool
	why         string
	// models: Bedrock only, which models it serves, read with a token count per model (backend_bedrock.go).
	models map[string]bool
	// probing: models whose check is queued, so a request for an unknown model queues it once.
	probing map[string]bool
}

// backupLocked is the state of the backup with this auth id, nil when it is not one.
func (s *backendSeriesSelector) backupLocked(authID string) *backupState {
	if !s.isBackup(authID) {
		return nil
	}
	if s.backupStates == nil {
		s.backupStates = make(map[string]*backupState, len(s.backupIDs))
	}
	state := s.backupStates[authID]
	if state == nil {
		state = &backupState{}
		s.backupStates[authID] = state
	}
	return state
}

// isBackup: backupIDs is fixed once the selector is built, so this needs no lock.
func (s *backendSeriesSelector) isBackup(authID string) bool {
	if authID == "" {
		return false
	}
	for _, id := range s.backupIDs {
		if id == authID {
			return true
		}
	}
	return false
}

func (s *backendSeriesSelector) backupNameLocked(authID string) string {
	if state := s.backupLocked(authID); state != nil && state.Name != "" {
		if state.bedrock() {
			return "bedrock"
		}
		return "api-" + state.Name
	}
	return "api-backup"
}

// backupDescriptionLocked says in words which backup is in use.
func (s *backendSeriesSelector) backupDescriptionLocked(authID string) string {
	state := s.backupLocked(authID)
	switch {
	case state == nil:
		return "a backup"
	case state.bedrock():
		return "Claude in Amazon Bedrock"
	case state.RenewsDay > 0:
		return "the API credits of " + state.Name
	}
	return "the paid API-key backup"
}

// nextRenewal is the first renewal of a credit key's credits after now: its day of the month at 00:00 UTC, or the
// month's last day when the month is shorter.
func nextRenewal(now time.Time, day int) time.Time {
	now = now.UTC()
	at := func(year int, month time.Month) time.Time {
		last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
		return time.Date(year, month, min(day, last), 0, 0, 0, 0, time.UTC)
	}
	if renewal := at(now.Year(), now.Month()); renewal.After(now) {
		return renewal
	}
	return at(now.Year(), now.Month()+1)
}

// backupOrderLocked is the order the backups are tried in: credit keys by their next renewal (configured order
// breaking ties), then Bedrock, then the other API keys.
func (s *backendSeriesSelector) backupOrderLocked(now time.Time) []string {
	tier := func(id string) int {
		state := s.backupLocked(id)
		switch {
		case state.RenewsDay > 0:
			return 0
		case state.bedrock():
			return 1
		}
		return 2
	}
	order := append([]string(nil), s.backupIDs...)
	sort.SliceStable(order, func(i, j int) bool {
		ti, tj := tier(order[i]), tier(order[j])
		if ti != tj || ti != 0 {
			return ti < tj
		}
		return nextRenewal(now, s.backupLocked(order[i]).RenewsDay).Before(nextRenewal(now, s.backupLocked(order[j]).RenewsDay))
	})
	return order
}

// usableBackupsLocked are the backups in order that can take a request for model; for a request through the proxy
// (not apiCaller) only those that are not inferenceOnly. Bedrock takes only a model it
// was checked to serve; a model not checked yet is queued for a check and skipped this once.
func (s *backendSeriesSelector) usableBackupsLocked(model string, apiCaller bool) []string {
	key := backendBlockedModelKey(model)
	var usable []string
	for _, id := range s.backupOrderLocked(s.now()) {
		state := s.backupLocked(id)
		if state.unavailable || !apiCaller && state.inferenceOnly() {
			continue
		}
		if state.bedrock() {
			served, known := state.models[key]
			if !known {
				s.queueModelCheckLocked(state, key)
			}
			if !served {
				continue
			}
		}
		usable = append(usable, id)
	}
	return usable
}

func (s *backendSeriesSelector) queueModelCheckLocked(state *backupState, model string) {
	if model == "" || s.modelChecks == nil || state.probing[model] {
		return
	}
	if len(state.models) >= bedrockMaxModels {
		// Full of names clients sent: forget the ones not served, so a new model can still be checked.
		for name, served := range state.models {
			if !served && !slicesContains(bedrockCheckModels, name) {
				delete(state.models, name)
			}
		}
		if len(state.models) >= bedrockMaxModels {
			return
		}
	}
	select {
	case s.modelChecks <- model:
		if state.probing == nil {
			state.probing = make(map[string]bool)
		}
		state.probing[model] = true
	default:
	}
}

// backupHealthy: the backup's last conclusive check found it usable.
func (s *backendSeriesSelector) backupHealthy(authID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.backupLocked(authID)
	return state != nil && state.checked && !state.unavailable
}

// backupModelNames are defaults followed by every other model recorded for the backup.
func (s *backendSeriesSelector) backupModelNames(authID string, defaults []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := append([]string(nil), defaults...)
	if state := s.backupLocked(authID); state != nil {
		others := make([]string, 0, len(state.models))
		for name := range state.models {
			if !slicesContains(defaults, name) {
				others = append(others, name)
			}
		}
		sort.Strings(others)
		names = append(names, others...)
	}
	return names
}

// setBackupModel records whether Bedrock serves model.
func (s *backendSeriesSelector) setBackupModel(authID, model string, served bool, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.backupLocked(authID)
	if state == nil {
		return
	}
	delete(state.probing, model)
	if state.models == nil {
		state.models = make(map[string]bool)
	}
	previous, known := state.models[model]
	state.models[model] = served
	if !known || previous != served {
		lg().Info("Bedrock model checked", "model", modelLabel(model), "served", served, "why", why)
	}
}

// setBackupModelInconclusive lets a request for model queue another check.
func (s *backendSeriesSelector) setBackupModelInconclusive(authID, model string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state := s.backupLocked(authID); state != nil {
		delete(state.probing, model)
	}
}

// noteBackupUpstream is the passive check: a backup request refused for credit marks that backup unavailable now.
func (s *backendSeriesSelector) noteBackupUpstream(authID string, record *backendUpstreamError) {
	if s == nil || !s.isBackup(authID) || !backendCreditExhausted(record) {
		return
	}
	s.setBackupHealth(authID, false, "a request was refused: credit balance too low")
}

func (s *backendSeriesSelector) setBackupHealth(authID string, available bool, why string) {
	s.mu.Lock()
	state := s.backupLocked(authID)
	if state == nil {
		s.mu.Unlock()
		return
	}
	changed := !state.checked || state.unavailable == available
	state.checked, state.unavailable, state.why = true, !available, why
	name := s.backupNameLocked(authID)
	s.mu.Unlock()
	if !changed {
		return
	}
	if available {
		lg().Info("backup available", "backup", name, "why", why)
		return
	}
	lg().Warn("backup unavailable: it is not used until a check finds it usable", "backup", name, "why", why)
}

// backupStateLocked says how the backups stand: with one, its state alone; with several, each by name.
func (s *backendSeriesSelector) backupStateLocked() string {
	if len(s.backupIDs) == 0 {
		return "none"
	}
	stateOf := func(id string) string {
		state := s.backupLocked(id)
		switch {
		case !state.checked:
			return "unchecked"
		case state.unavailable:
			return "unavailable"
		}
		return "available"
	}
	if len(s.backupIDs) == 1 {
		return stateOf(s.backupIDs[0])
	}
	parts := make([]string, 0, len(s.backupIDs))
	for _, id := range s.backupOrderLocked(s.now()) {
		parts = append(parts, s.backupNameLocked(id)+"="+stateOf(id))
	}
	return strings.Join(parts, ",")
}

// newBackupCreditCheck counts the tokens of a one-word message with the backup key.
func newBackupCreditCheck(apiKey, baseURL string, client *http.Client) backupCheckFunc {
	body := []byte(`{"model":"` + backendBackupCheckModel + `","messages":[{"role":"user","content":"ping"}]}`)
	return func(ctx context.Context) (bool, bool, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/messages/count_tokens", bytes.NewReader(body))
		if err != nil {
			return false, false, "could not build the check"
		}
		req.Header.Set("x-api-key", apiKey)
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("content-type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return false, false, "the check did not reach Anthropic"
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		record := &backendUpstreamError{status: resp.StatusCode, headers: resp.Header, body: raw}
		switch {
		case resp.StatusCode == http.StatusOK:
			return true, true, "a token count was answered"
		case backendCreditExhausted(record):
			return false, true, "credit balance too low"
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return false, true, "the key was refused (HTTP " + http.StatusText(resp.StatusCode) + ")"
		case resp.StatusCode == http.StatusNotFound:
			// Authorized and past billing; only the check's model is not offered to this organization.
			return true, true, "the key works (the check's model is not offered)"
		}
		return false, false, "inconclusive (HTTP " + http.StatusText(resp.StatusCode) + ")"
	}
}

// startBackupCreditChecks runs the check at start and on every tick; an inconclusive result changes nothing.
func startBackupCreditChecks(ctx context.Context, s *backendSeriesSelector, authID string, check backupCheckFunc, ticks <-chan time.Time) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		run := func() {
			if available, conclusive, why := check(ctx); conclusive && ctx.Err() == nil {
				s.setBackupHealth(authID, available, why)
			}
		}
		run()
		if ticks == nil {
			ticks = jitteredTicks(ctx, backendBackupCheckInterval, backendPollJitterFraction)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case _, open := <-ticks:
				if !open {
					return
				}
				run()
			}
		}
	}()
	return done
}
