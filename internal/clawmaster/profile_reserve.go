package clawmaster

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A profile reserve is the owner's opt-in exception to "the poll is advisory": a reserve of N on a
// subscription profile holds the last N% of its weekly allowance back. Past the threshold, once the polled
// weekly usage reaches (100 - N)% (always, for N = 100, whatever the poll says), the profile is either
// out, exactly as a subscription Anthropic rejected with a credential-scoped 429 is (reservedLocked), or,
// in last-resort mode, still in but ranked after every other subscription (lastResortLocked): used only
// when all the others are out, and still before the paid API-key backup. N = 0 or no entry is the
// ordinary behaviour. Only the weekly window counts, and the API-key backup is never reserved.
//
// PROFILE=N first-days D limits the reserve to the first D days of each weekly window (the days after
// each weekly reset): PROFILE=100 first-days 5 keeps the pool off a subscription for five days after
// every reset, so its owner has those days to themselves, and lets the pool use what is left in the
// last two. While the weekly reset is not known the reserve applies, as if in those days.
//
// PROFILE=N owner NAME names the subscription's owner: the client account (its --account-label name) whose
// requests it is. The owner's requests go to it first, whatever its rank, a self-contained conversation of
// theirs moves to it, and its reserve never holds it out from them; everyone else's requests see the
// reserve as usual. PROFILE=0 owner NAME is owner preference with no reserve.

// profileReserveRetryAfter is the retry-after the pool gives for a reserved subscription that has no
// weekly reset to wait for: one held at 100 (only a change to the reserve file lifts it), or one whose
// reset is not known.
const profileReserveRetryAfter = time.Hour

// profileReserveLastResort is the mode word for PROFILE=N last-resort.
const profileReserveLastResort = "last-resort"

// profileReserveBanked is the reserve state (not a file word) of a subscription whose reserve is lifted
// while a weekly limit reset is banked (pastReserveLocked).
const profileReserveBanked = "banked"

// profileReserveFirstDays is the word for PROFILE=N first-days D: the reserve applies only in the first D
// days (1 to 6) of each weekly window.
const profileReserveFirstDays = "first-days"

// profileReserveOwner is the word for PROFILE=N owner NAME.
const profileReserveOwner = "owner"

// backendWeek is the length of a subscription's weekly window.
const backendWeek = 7 * 24 * time.Hour

// ProfileReserve is one profile's reserve: the percent of its week held back, whether past that
// threshold it is a last resort rather than out, and, when FirstDays is set, that it applies only in the
// first FirstDays days of each weekly window.
type ProfileReserve struct {
	Percent    int
	LastResort bool
	FirstDays  int
	Owner      string // the client account (its --account-label name) the subscription belongs to, or ""
}

func (r ProfileReserve) String() string {
	s := strconv.Itoa(r.Percent)
	if r.LastResort {
		s += " " + profileReserveLastResort
	}
	if r.FirstDays > 0 {
		s += " " + profileReserveFirstDays + " " + strconv.Itoa(r.FirstDays)
	}
	if r.Owner != "" {
		s += " " + profileReserveOwner + " " + r.Owner
	}
	return s
}

var profileReserves atomic.Pointer[map[string]ProfileReserve]

// SetProfileReserves swaps in the reserves the pool uses (profile name -> reserve) and reports whether
// they changed.
func SetProfileReserves(reserves map[string]ProfileReserve) bool {
	next := maps.Clone(reserves)
	if next == nil {
		next = map[string]ProfileReserve{}
	}
	previous := profileReserves.Swap(&next)
	if previous == nil {
		return len(next) > 0
	}
	return !maps.Equal(*previous, next)
}

// profileReserveFor is the reserve configured for a profile name, the zero reserve when none.
func profileReserveFor(name string) ProfileReserve {
	if current := profileReserves.Load(); current != nil {
		return (*current)[name]
	}
	return ProfileReserve{}
}

var profileReservePercent = regexp.MustCompile(`^[0-9]{1,3}$`)

var profileReserveDays = regexp.MustCompile(`^[1-6]$`)

// profileReserveOwnerName is an account label as the metrics carry it (sanitizeDimension's alphabet).
var profileReserveOwnerName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

// ParseProfileReserves reads PROFILE=N lines, each optionally followed by last-resort, first-days D and
// owner NAME in any order: N an integer from 0 to 100, D from 1 to 6, NAME an account label (letters,
// digits, '.', '_', '-'), a line starting with # a comment, blank lines ignored. Any other line (another
// word, a word twice), a percent outside 0..100, a day count outside 1..6 or a profile named twice makes the
// whole file invalid. The error names the
// line number and what is wrong, never the line's text.
func ParseProfileReserves(data []byte) (map[string]ProfileReserve, error) {
	reserves := make(map[string]ProfileReserve)
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || ValidateProfileName(name) != nil {
			return nil, fmt.Errorf("line %d: a profile reserve must be PROFILE=N or PROFILE=N %s", i+1, profileReserveLastResort)
		}
		fields := strings.Fields(value)
		if len(fields) == 0 || !profileReservePercent.MatchString(fields[0]) {
			return nil, fmt.Errorf("line %d: the reserve of %s must be a whole percent from 0 to 100", i+1, name)
		}
		percent, err := strconv.Atoi(fields[0])
		if err != nil || percent > 100 {
			return nil, fmt.Errorf("line %d: the reserve of %s must be a whole percent from 0 to 100", i+1, name)
		}
		reserve := ProfileReserve{Percent: percent}
		for rest := fields[1:]; len(rest) > 0; {
			switch {
			case rest[0] == profileReserveLastResort && !reserve.LastResort:
				reserve.LastResort, rest = true, rest[1:]
			case rest[0] == profileReserveFirstDays && reserve.FirstDays == 0 && len(rest) > 1 && profileReserveDays.MatchString(rest[1]):
				reserve.FirstDays, _ = strconv.Atoi(rest[1])
				rest = rest[2:]
			case rest[0] == profileReserveOwner && reserve.Owner == "" && len(rest) > 1 && profileReserveOwnerName.MatchString(rest[1]):
				reserve.Owner, rest = rest[1], rest[2:]
			default:
				return nil, fmt.Errorf("line %d: after the percent of %s the only words allowed are %s, %s D (D from 1 to 6) and %s NAME, each once", i+1, name, profileReserveLastResort, profileReserveFirstDays, profileReserveOwner)
			}
		}
		if _, seen := reserves[name]; seen {
			return nil, fmt.Errorf("line %d: %s is named twice", i+1, name)
		}
		reserves[name] = reserve
	}
	return reserves, nil
}

// LoadProfileReserves reads and parses a --profile-reserve-file.
func LoadProfileReserves(file string) (map[string]ProfileReserve, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("cannot read --profile-reserve-file")
	}
	return ParseProfileReserves(data)
}

// describeProfileReserves is the reserves as "profile=N" (with "/last-resort" and "/first-days=D" when
// set) in name order, for the log.
func describeProfileReserves(reserves map[string]ProfileReserve) string {
	pairs := make([]string, 0, len(reserves))
	for name, reserve := range reserves {
		pair := fmt.Sprintf("%s=%d", name, reserve.Percent)
		if reserve.LastResort {
			pair += "/" + profileReserveLastResort
		}
		if reserve.FirstDays > 0 {
			pair += fmt.Sprintf("/%s=%d", profileReserveFirstDays, reserve.FirstDays)
		}
		if reserve.Owner != "" {
			pair += "/" + profileReserveOwner + "=" + reserve.Owner
		}
		pairs = append(pairs, pair)
	}
	sort.Strings(pairs)
	if len(pairs) == 0 {
		return "none"
	}
	return strings.Join(pairs, " ")
}

// StartProfileReserves loads the reserve file once and then watches it (WatchProfileReserves) until ctx
// ends. A file that is missing or does not parse holds no profile back and is logged; the server starts
// regardless.
func StartProfileReserves(ctx context.Context, file string, every time.Duration) {
	start := accountLabelsFingerprint(file) // before the read: a change made right after it is still seen
	if reserves, err := LoadProfileReserves(file); err != nil {
		lg().Warn("profile reserve file was not loaded; no profile is held in reserve until it loads", "why", err.Error())
	} else {
		SetProfileReserves(reserves)
		lg().Info("profile reserves loaded", "reserves", describeProfileReserves(reserves))
	}
	go watchProfileReservesFrom(ctx, file, start, every)
}

// WatchProfileReserves re-reads the reserve file when it changes (a new inode, size or modification time:
// replace it with a rename) and swaps the reserves in, so a change reaches routing without a restart. A
// change is acted on only once it has held still for one check: a file edited in place can be read
// half-written, and a prefix may parse (PROFILE=100 cut to PROFILE=1, or an empty file, which is no
// reserves). A file that does not load keeps the reserves in use, and the failure is logged once for that
// version of the file. It returns when ctx ends.
func WatchProfileReserves(ctx context.Context, file string, every time.Duration) {
	watchProfileReservesFrom(ctx, file, accountLabelsFingerprint(file), every)
}

func watchProfileReservesFrom(ctx context.Context, file, last string, every time.Duration) {
	watch := &profileReserveWatch{file: file, last: last}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		watch.check()
	}
}

// profileReserveWatch is the watcher's state: the fingerprint last acted on, and a new one seen once and
// waiting to be seen unchanged at the next check.
type profileReserveWatch struct {
	file, last, pending string
}

// check is one look at the file. A new fingerprint is loaded only when the previous check saw the same
// one, so a write still in progress at one check is never loaded.
func (w *profileReserveWatch) check() {
	now := accountLabelsFingerprint(w.file)
	if now == "" || now == w.last {
		w.pending = ""
		return
	}
	if now != w.pending {
		w.pending = now
		return
	}
	w.last, w.pending = now, ""
	reserves, err := LoadProfileReserves(w.file)
	if err != nil {
		lg().Warn("profile reserve file changed but was not loaded; the previous reserves stay", "why", err.Error())
		return
	}
	if SetProfileReserves(reserves) {
		lg().Info("profile reserves loaded", "reserves", describeProfileReserves(reserves))
	}
}

// ---------------------------------------------------------------- selection

// profileReserveLocked is the reserve configured for a subscription (none for the API-key backup, which
// is never reserved, and for a profile with no name).
func (s *backendSeriesSelector) profileReserveLocked(authID string) ProfileReserve {
	if authID == "" || s.isBackup(authID) {
		return ProfileReserve{}
	}
	name := s.names[authID]
	if name == "" {
		return ProfileReserve{}
	}
	if s.reserveFor != nil {
		return s.reserveFor(name)
	}
	return profileReserveFor(name)
}

// pastReserveLocked reports whether the subscription is past its reserve's threshold now: always at a
// reserve of 100, else once the weekly usage the poll and response headers report reaches (100 - N)% of
// the allowance. An unknown weekly figure is not past it (the poll stays advisory otherwise), and the
// week's reset (currentQuotaLocked starts a new week at 0) brings it back. A first-days reserve is never
// past after its days (reserveDaysEndLocked), nor while a usage poll up to resetGrantsLiftMaxAge old found a
// weekly limit reset banked (weeklyResetBankedLocked): that reset is lost unless the week is used up and the reset claimed before
// it expires, so the pool drains the subscription first and the claim gives its owner the week back. A
// change is logged once.
func (s *backendSeriesSelector) pastReserveLocked(authID string) (ProfileReserve, bool) {
	reserve := s.profileReserveLocked(authID)
	q := s.currentQuotaLocked(authID)
	past := reserve.Percent >= 100 || reserve.Percent > 0 && q.known && q.used >= float64(100-reserve.Percent)/100
	if end := s.reserveDaysEndLocked(reserve, q); past && !end.IsZero() && !s.now().Before(end) {
		past = false
	}
	state := ""
	switch {
	case past && s.weeklyResetBankedLocked(authID):
		past, state = false, profileReserveBanked
	case past && reserve.LastResort:
		state = profileReserveLastResort
	case past:
		state = "out"
	}
	s.noteReserveLocked(authID, state, reserve, q)
	return reserve, past
}

// weeklyResetBankedLocked is whether the subscription has a weekly limit reset to claim, by a poll recent
// enough to give the pool a week its reserve keeps: resetGrantsLiftMaxAge, tighter than the ranking's
// (bankedResetLocked), so a claim the failing polls have not shown yet does not keep the reserve lifted.
func (s *backendSeriesSelector) weeklyResetBankedLocked(authID string) bool {
	polled, known := s.resetGrants[authID]
	return known && polled.grants.Weekly > 0 && s.nowOrReal().Sub(polled.at) <= resetGrantsLiftMaxAge
}

// reserveDaysEndLocked is when a first-days reserve stops applying in the current week: D days after the
// window began, which is (7 - D) days before the weekly reset. Zero for a reserve without first-days, and
// while the weekly reset is not known (the reserve then applies, as if in its days).
func (s *backendSeriesSelector) reserveDaysEndLocked(reserve ProfileReserve, q backendWeeklyQuota) time.Time {
	if reserve.FirstDays <= 0 || !q.known || q.resetsAt.IsZero() {
		return time.Time{}
	}
	return q.resetsAt.Add(-backendWeek + time.Duration(reserve.FirstDays)*24*time.Hour)
}

// reservedLocked: the subscription's reserve takes it out of the pool now (past its threshold, not in
// last-resort mode). Never for the request of its owner (ownedByRequesterLocked).
func (s *backendSeriesSelector) reservedLocked(authID string) bool {
	reserve, past := s.pastReserveLocked(authID)
	return past && !reserve.LastResort && !s.ownedByRequesterLocked(authID)
}

// lastResortLocked: the subscription is past its last-resort reserve, so it ranks after every other
// subscription (but before the API-key backup). Never for the request of its owner.
func (s *backendSeriesSelector) lastResortLocked(authID string) bool {
	reserve, past := s.pastReserveLocked(authID)
	return past && reserve.LastResort && !s.ownedByRequesterLocked(authID)
}

// ownedByRequesterLocked: the request being picked for (s.requester, set by pick) comes from the client
// account the subscription's reserve names as its owner.
func (s *backendSeriesSelector) ownedByRequesterLocked(authID string) bool {
	if s.requester == "" {
		return false
	}
	return s.profileReserveLocked(authID).Owner == s.requester
}

// heldLocked: the subscription is out of the pool, by Anthropic's rejection of a real request (a
// credential-scoped 429 still in force) or by its reserve.
func (s *backendSeriesSelector) heldLocked(authID string) bool {
	blocked := s.quotaBlockedLocked(authID)
	return s.reservedLocked(authID) || blocked
}

// reservedNoteLocked completes an all-out refusal's reason when a reserve holds any subscription out.
func (s *backendSeriesSelector) reservedNoteLocked() string {
	for _, authID := range s.authIDs {
		if s.reservedLocked(authID) {
			return " or held out of the pool by their reserve"
		}
	}
	return ""
}

// reserveBackLocked is when a reserved subscription is next in the pool: the end of its days for a
// first-days reserve, else its weekly reset for a reserve below 100 (zero when no reset is known), never
// (zero) for 100.
func (s *backendSeriesSelector) reserveBackLocked(authID string) time.Time {
	reserve := s.profileReserveLocked(authID)
	q := s.currentQuotaLocked(authID)
	if end := s.reserveDaysEndLocked(reserve, q); !end.IsZero() {
		return end
	}
	if reserve.Percent >= 100 {
		return time.Time{}
	}
	return q.resetsAt
}

// reserveRefusalLocked: this request cannot leave a reserved subscription (opaque state bound to it):
// the 429 a rejected subscription gets, until the week resets, or in an hour when nothing but a change
// to the reserve file lifts it.
func (s *backendSeriesSelector) reserveRefusalLocked(authID string) *backendRefusalError {
	reserve := s.profileReserveLocked(authID)
	percent := reserve.Percent
	back := s.reserveBackLocked(authID)
	refusal := &backendRefusalError{kind: backendRefusalQuota, authID: authID, resetAt: back}
	name := s.profileNameLocked(authID)
	if back.IsZero() {
		refusal.resetAt = s.nowOrReal().Add(profileReserveRetryAfter)
	}
	if reserve.FirstDays > 0 {
		when := "once its week's reset is known"
		if !back.IsZero() {
			when = "at " + back.UTC().Format(time.RFC3339)
		}
		refusal.reason = fmt.Sprintf("subscription %s is held out of the pool for the first %d days of its week (reserve %d%%), and this conversation's state is bound to it and cannot move to another subscription; it returns %s, or start a new conversation", name, reserve.FirstDays, percent, when)
	} else if percent >= 100 {
		refusal.reason = fmt.Sprintf("subscription %s is held out of the pool (reserve 100%%), and this conversation's state is bound to it and cannot move to another subscription; start a new conversation", name)
	} else {
		refusal.reason = fmt.Sprintf("subscription %s has reached its reserve (%d%% of its week held out of the pool; %v%% used), and this conversation's state is bound to it and cannot move to another subscription; it returns at the weekly reset, or start a new conversation", name, percent, usedPct(s.currentQuotaLocked(authID)))
	}
	return refusal
}

// noteReserveLocked logs, once per change, a subscription entering reserve-out or last-resort, or leaving
// either, or lifted while a weekly reset is banked. state is "", "out", "last-resort" or "banked".
func (s *backendSeriesSelector) noteReserveLocked(authID, state string, reserve ProfileReserve, q backendWeeklyQuota) {
	if s.reserveState == nil {
		if state == "" {
			return
		}
		s.reserveState = make(map[string]string, len(s.authIDs))
	}
	if s.reserveState[authID] == state {
		return
	}
	fields := []any{"profile", s.profileNameLocked(authID), "reserve_pct", reserve.Percent, "threshold_pct", 100 - reserve.Percent,
		"used_pct", usedPct(q), "resets_in", s.resetsIn(q)}
	if reserve.FirstDays > 0 {
		fields = append(fields, "first_days", reserve.FirstDays)
	}
	switch state {
	case "out":
		s.reserveState[authID] = state
		lg().Info("profile held in reserve: out of the pool", fields...)
	case profileReserveLastResort:
		s.reserveState[authID] = state
		lg().Info("profile past its reserve: used only as a last resort", fields...)
	case profileReserveBanked:
		s.reserveState[authID] = state
		delete(s.lastResortInUse, authID)
		lg().Info("profile reserve lifted: a weekly limit reset is banked", fields...)
	default:
		delete(s.reserveState, authID)
		delete(s.lastResortInUse, authID)
		lg().Info("profile released from reserve: back in the pool", fields...)
	}
}

// noteLastResortUse logs, once each time it starts, that a request went to a subscription past its
// last-resort reserve (every other subscription was out). A pick of any other subscription ends that
// episode, so the next last-resort use is logged again.
func (s *backendSeriesSelector) noteLastResortUse(sessionID string, picked *coreauth.Auth) {
	if picked == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	s.initializeLocked()
	if s.isBackup(picked.ID) || !s.lastResortLocked(picked.ID) {
		clear(s.lastResortInUse)
		return
	}
	if s.lastResortInUse[picked.ID] {
		return
	}
	// A conversation that stayed on it while others could serve is not a last-resort use.
	for _, authID := range s.authIDs {
		if authID != picked.ID && !s.heldLocked(authID) && !s.lastResortLocked(authID) {
			return
		}
	}
	if s.lastResortInUse == nil {
		s.lastResortInUse = make(map[string]bool, len(s.authIDs))
	}
	s.lastResortInUse[picked.ID] = true
	q := s.currentQuotaLocked(picked.ID)
	reserve := s.profileReserveLocked(picked.ID)
	lg().Info("last-resort profile used: every other subscription is out", "profile", s.profileNameLocked(picked.ID),
		"session", sessionTag(sessionID), "reserve_pct", reserve.Percent, "threshold_pct", 100-reserve.Percent, "used_pct", usedPct(q))
}
