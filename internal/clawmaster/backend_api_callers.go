package clawmaster

import (
	"context"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// API callers are requests that arrived on the apps' Messages API listener (ProxyOptions.APIListen), not through
// the proxy Claude Code runs behind. They are the only requests the credit keys and Bedrock serve: the credits'
// terms cover the API and the Agent SDK, not Claude Code. And they never use a subscription: a subscription's login
// is for Claude Code and claude.ai, not for powering an app.
type apiCallerCtxKey struct{}

func withAPICaller(ctx context.Context) context.Context {
	return context.WithValue(ctx, apiCallerCtxKey{}, true)
}

func isAPICaller(ctx context.Context) bool {
	caller, _ := ctx.Value(apiCallerCtxKey{}).(bool)
	return caller
}

// noteAPICallerSelection logs an app's refused request, once a minute per reason, at info: the routing summary and
// the "no inference account could be chosen" line (which the NoAccountAvailable alarm counts) are about Claude Code's
// subscriptions, which an app never uses. Its requests are counted per client ("api") by the request meter.
func (s *backendSeriesSelector) noteAPICallerSelection(model string, err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limiter == nil {
		s.limiter = newEvery(time.Minute)
	}
	if s.limiter.allow("api-refusal:" + err.Error()) {
		lg().Info("an app's request was refused", "model", modelLabel(model), "reason", err.Error())
	}
}

// pickForAPICallerLocked serves an API caller from the backups in order (credits by soonest renewal, then Bedrock
// for a model it serves, then the paid key), whatever the subscriptions have left. It binds no conversation: an
// API caller's request carries its whole context. Interactive Claude Code pointed at this endpoint is refused, so
// the endpoint cannot be used to run Claude Code on the credits.
func (s *backendSeriesSelector) pickForAPICallerLocked(ctx context.Context, model, availabilityModel string, opts coreexecutor.Options, auths []*coreauth.Auth) (*coreauth.Auth, error) {
	if interactiveClaudeCode(opts.Headers) {
		return nil, backendRefuse(backendRefusalInvalid, "this endpoint serves apps and SDK calls, not interactive Claude Code; run Claude Code through claw-master connect")
	}
	for _, id := range s.usableBackupsLocked(availabilityModel, true) {
		if picked, _, err := s.pickBackupLocked(ctx, id, model, opts, auths, ""); err == nil {
			return picked, nil
		}
	}
	return nil, &backendRefusalError{kind: backendRefusalQuota, apiCaller: true, reason: "no credit key, Bedrock or paid key can take " + modelLabel(availabilityModel) + " now"}
}
