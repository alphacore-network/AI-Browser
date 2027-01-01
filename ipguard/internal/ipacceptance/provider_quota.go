package ipacceptance

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"
)

type ProviderQuotaLimit struct {
	PerMinute int
	PerDay    int
	Cooldown  time.Duration
}

type providerQuotaWindow struct {
	minuteKey     int64
	minuteCount   int
	dayKey        string
	dayCount      int
	cooldownUntil time.Time
}

// QuotaAuthority counts for every worker together and survives restarts. The
// server is the authority; a worker reaches it over the worker API.
type QuotaAuthority interface {
	AcquireProviderQuota(ctx context.Context, provider string) (bool, error)
	StartProviderCooldown(ctx context.Context, provider string) error
}

// ProviderQuotaGuard limits one process. With an Authority set, the shared count
// decides, and the local one only bounds usage while the server is unreachable.
type ProviderQuotaGuard struct {
	Authority QuotaAuthority

	mu     sync.Mutex
	limits map[string]ProviderQuotaLimit
	state  map[string]*providerQuotaWindow
	now    func() time.Time
}

func NewProviderQuotaGuard(limits map[string]ProviderQuotaLimit, nowFn func() time.Time) *ProviderQuotaGuard {
	if nowFn == nil {
		nowFn = time.Now
	}
	copied := make(map[string]ProviderQuotaLimit, len(limits))
	for k, v := range limits {
		copied[k] = v
	}
	return &ProviderQuotaGuard{
		limits: copied,
		state:  make(map[string]*providerQuotaWindow),
		now:    nowFn,
	}
}

var defaultProviderLimits = map[string]ProviderQuotaLimit{
	"ipapi-is":        {PerMinute: 30, PerDay: 950, Cooldown: 10 * time.Minute},
	"proxycheck":      {PerMinute: 30, PerDay: 950, Cooldown: 10 * time.Minute},
	"ipquery_peering": {PerMinute: 60, PerDay: 5000, Cooldown: 5 * time.Minute},
	"ipwho":           {PerMinute: 60, PerDay: 5000, Cooldown: 5 * time.Minute},
	"ipok":            {PerMinute: 20, PerDay: 1000, Cooldown: 15 * time.Minute},
	"iprisk":          {PerMinute: 20, PerDay: 1000, Cooldown: 15 * time.Minute},
	"abuseipdb":       {PerMinute: 30, PerDay: 950, Cooldown: 15 * time.Minute},
	"ipinfo":          {PerMinute: 60, PerDay: 1500, Cooldown: 10 * time.Minute},
	"ip2location":     {PerMinute: 30, PerDay: 950, Cooldown: 15 * time.Minute},
	"ipqs":            {PerMinute: 20, PerDay: 200, Cooldown: 15 * time.Minute},
	"stopforumspam":   {PerMinute: 60, PerDay: 10000, Cooldown: 5 * time.Minute},
	"greynoise":       {PerMinute: 30, PerDay: 500, Cooldown: 15 * time.Minute},
	"ipregistry":      {PerMinute: 60, PerDay: 3000, Cooldown: 10 * time.Minute},
	"ipdata":          {PerMinute: 45, PerDay: 1450, Cooldown: 10 * time.Minute},
	"scamalytics":     {PerMinute: 30, PerDay: 500, Cooldown: 15 * time.Minute},
}

func NewDefaultProviderQuotaGuard() *ProviderQuotaGuard {
	return NewProviderQuotaGuard(defaultProviderLimits, time.Now)
}

// take counts one request unless a limit or a cooldown forbids it.
func (st *providerQuotaWindow) take(lim ProviderQuotaLimit, now time.Time) bool {
	now = now.UTC()
	if st.cooldownUntil.After(now) {
		return false
	}
	if minute := now.Unix() / 60; st.minuteKey != minute {
		st.minuteKey, st.minuteCount = minute, 0
	}
	if day := now.Format("2006-01-02"); st.dayKey != day {
		st.dayKey, st.dayCount = day, 0
	}
	if lim.PerDay > 0 && st.dayCount >= lim.PerDay || lim.PerMinute > 0 && st.minuteCount >= lim.PerMinute {
		return false
	}
	st.minuteCount++
	st.dayCount++
	return true
}

func (g *ProviderQuotaGuard) acquire(ctx context.Context, provider string) bool {
	if !g.Allow(provider) {
		return false
	}
	if g == nil || g.Authority == nil {
		return true
	}
	allowed, err := g.Authority.AcquireProviderQuota(ctx, provider)
	if err != nil {
		log.Printf("shared quota for %s unavailable, using this worker's own count: %v", provider, err)
		return true
	}
	return allowed
}

func (g *ProviderQuotaGuard) startCooldown(ctx context.Context, provider string) {
	g.RecordRateLimit(provider)
	if g == nil || g.Authority == nil {
		return
	}
	if err := g.Authority.StartProviderCooldown(ctx, provider); err != nil {
		log.Printf("shared cooldown for %s not recorded: %v", provider, err)
	}
}

func (g *ProviderQuotaGuard) Allow(provider string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	lim, hasLimit := g.limits[provider]
	if !hasLimit {
		return true
	}
	st, ok := g.state[provider]
	if !ok {
		st = &providerQuotaWindow{}
		g.state[provider] = st
	}
	return st.take(lim, g.now())
}

func (g *ProviderQuotaGuard) RecordRateLimit(provider string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	lim, ok := g.limits[provider]
	cooldown := 10 * time.Minute
	if ok && lim.Cooldown > 0 {
		cooldown = lim.Cooldown
	}
	st, exists := g.state[provider]
	if !exists {
		st = &providerQuotaWindow{}
		g.state[provider] = st
	}
	st.cooldownUntil = g.now().UTC().Add(cooldown)
}

func (g *ProviderQuotaGuard) InCooldown(provider string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.state[provider]
	return ok && st.cooldownUntil.After(g.now().UTC())
}

func (r *Runner) runQuotaProtected(ctx context.Context, provider string, fn func() (Check, *IPAttributes)) (Check, *IPAttributes) {
	if !r.QuotaGuard.acquire(ctx, provider) {
		return facts(provider, "review", "provider_quota_exhausted"), nil
	}
	ch, attrs := fn()
	if ch.HTTPStatus == http.StatusTooManyRequests || ch.Reason == "provider_rate_limited" {
		r.QuotaGuard.startCooldown(ctx, provider)
	}
	return ch, attrs
}
