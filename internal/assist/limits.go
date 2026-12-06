package assist

import (
	"context"
	"sync"
	"time"
)

// Limits are kept in memory per relay instance, like RELAY_MAX_SESSIONS: with N replicas the real limit is up to N
// times the setting, which is fine for a cost guard.
type Limits struct {
	// RatePerHour is how many requests one person may make in an hour (AI_RATE_PER_HOUR).
	RatePerHour int
	// TokensPerDay is how many tokens one person may use in a UTC day (AI_TOKENS_PER_DAY).
	TokensPerDay int
	// TokensPerDayTotal is the instance's daily cap for everyone together (AI_TOKENS_PER_DAY_TOTAL).
	TokensPerDayTotal int
}

// maxPeople bounds what is remembered; past it, people with nothing in the last hour and nothing running are
// forgotten first (forget).
const maxPeople = 50_000

// reasonBudget is the log's reason for a refusal over a token budget.
const reasonBudget = "budget"

// limiter applies the limits, and keeps one call in flight per person: a new one cancels the old.
type limiter struct {
	limits Limits

	mu     sync.Mutex
	people map[string]*use
	day    string
	total  int
	serial uint64
}

// use is one person's: their requests of the last hour, their tokens today, and the call they have running.
type use struct {
	calls   []time.Time
	day     string
	tokens  int
	running context.CancelFunc
	serial  uint64
}

func newLimiter(limits Limits) *limiter {
	return &limiter{limits: limits, people: map[string]*use{}}
}

func dayOf(now time.Time) string { return now.UTC().Format(time.DateOnly) }

// untilTomorrow is the time to the next UTC midnight, when the daily budgets start again.
func untilTomorrow(now time.Time) time.Duration {
	utc := now.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day()+1, 0, 0, 0, 0, time.UTC).Sub(utc)
}

// reservation is what admit set aside for one call: an estimate of its tokens, charged to the person and the
// instance until settle replaces it with what the provider says the call used.
type reservation struct {
	key    string
	day    string
	tokens int
}

// admit counts a request against the limits and reserves its estimated tokens, or refuses it without counting it.
// The estimate stays charged until settle: concurrent calls see each other's, and a call that never reports its
// usage (cancelled, timed out, failed) keeps it. A call is let through while what is spent and reserved is under the
// cap, so a cap is passed by at most one call's estimate (and a cap smaller than one estimate still lets a call
// through each day).
func (l *limiter) admit(key string, estimate int, now time.Time) (*reservation, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	today := l.today(now)
	if l.total >= l.limits.TokensPerDayTotal {
		return nil, &Refusal{Code: CodeRateLimited, Reason: reasonBudget, RetryAfter: untilTomorrow(now)}
	}
	person := l.person(key, now)
	if person.day != today {
		person.day, person.tokens = today, 0
	}
	if person.tokens >= l.limits.TokensPerDay {
		return nil, &Refusal{Code: CodeRateLimited, Reason: reasonBudget, RetryAfter: untilTomorrow(now)}
	}
	person.calls = since(person.calls, now.Add(-time.Hour))
	if len(person.calls) >= l.limits.RatePerHour {
		return nil, &Refusal{Code: CodeRateLimited, Reason: CodeRateLimited, RetryAfter: person.calls[0].Add(time.Hour).Sub(now)}
	}
	person.calls = append(person.calls, now)
	estimate = max(estimate, 0)
	person.tokens += estimate
	l.total += estimate
	return &reservation{key: key, day: today, tokens: estimate}, nil
}

// today is now's UTC day; a new day starts the instance's total again.
func (l *limiter) today(now time.Time) string {
	today := dayOf(now)
	if l.day != today {
		l.day, l.total = today, 0
	}
	return today
}

// since keeps the times after from.
func since(times []time.Time, from time.Time) []time.Time {
	kept := times[:0]
	for _, at := range times {
		if at.After(from) {
			kept = append(kept, at)
		}
	}
	return kept
}

// settle replaces a reservation by the tokens the call really used. Nothing used (the provider never said) keeps
// the estimate: a call that was cancelled, timed out or failed after it was sent may still be billed.
func (l *limiter) settle(held *reservation, used int, now time.Time) {
	if held == nil || used <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	change := used - held.tokens
	// A reservation of yesterday was counted in yesterday's totals: today's are charged what was used, in full.
	if l.today(now) != held.day {
		change = used
	}
	l.total = max(l.total+change, 0)
	person := l.person(held.key, now)
	if person.day != l.day {
		person.day, person.tokens, change = l.day, 0, used
	}
	person.tokens = max(person.tokens+change, 0)
}

// person returns key's record, making one (and room for it) when there is none.
func (l *limiter) person(key string, now time.Time) *use {
	if person, ok := l.people[key]; ok {
		return person
	}
	if len(l.people) >= maxPeople {
		l.forget(now)
	}
	person := &use{}
	l.people[key] = person
	return person
}

// forget drops the people who asked nothing in the last hour and have nothing running; their day's tokens go with
// them, which costs at most one more hour of requests each. When everyone asked within the hour, the one who asked
// least recently and has nothing running goes, so the map never holds more than maxPeople people plus those with a
// call running (at most one each, and each needs an open session).
func (l *limiter) forget(now time.Time) {
	hourAgo := now.Add(-time.Hour)
	oldest, oldestAt := "", now
	for key, person := range l.people {
		if person.running != nil {
			continue
		}
		last := time.Time{}
		if len(person.calls) > 0 {
			last = person.calls[len(person.calls)-1]
		}
		if !last.After(hourAgo) {
			delete(l.people, key)
		} else if last.Before(oldestAt) {
			oldest, oldestAt = key, last
		}
	}
	if len(l.people) >= maxPeople && oldest != "" {
		delete(l.people, oldest)
	}
}

// start registers key's call, cancelling the one they had running. The function returned ends it.
func (l *limiter) start(ctx context.Context, key string, now time.Time) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	person := l.person(key, now)
	if person.running != nil {
		person.running()
	}
	l.serial++
	serial := l.serial
	person.running, person.serial = cancel, serial
	return ctx, func() {
		cancel()
		l.mu.Lock()
		defer l.mu.Unlock()
		if person.serial == serial {
			person.running = nil
		}
	}
}
