package ipacceptance

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type entryGate struct {
	sem         chan struct{}
	mu          sync.Mutex
	nextAllowed time.Time
	interval    time.Duration
}

type EntryLimiter struct {
	maxConc int
	rps     int
	gates   sync.Map // string(host:port) -> *entryGate
}

func NewEntryLimiter(maxConc, rps int) *EntryLimiter {
	if maxConc <= 0 {
		maxConc = 4
	}
	if rps <= 0 {
		rps = 20
	}
	return &EntryLimiter{maxConc: maxConc, rps: rps}
}

func parseEnvPositiveInt(key string, fallback int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

var defaultEntryLimiter = NewEntryLimiter(
	parseEnvPositiveInt("IPGUARD_ENTRY_MAX_CONCURRENCY", 4),
	parseEnvPositiveInt("IPGUARD_ENTRY_RPS", 20),
)

func (l *EntryLimiter) gate(p Endpoint) *entryGate {
	if l == nil || p.Host == "" || p.Port <= 0 {
		return nil
	}
	key := net.JoinHostPort(p.Host, itoa(p.Port))
	raw, ok := l.gates.Load(key)
	if !ok {
		raw, _ = l.gates.LoadOrStore(key, &entryGate{
			sem:      make(chan struct{}, l.maxConc),
			interval: time.Second / time.Duration(l.rps),
		})
	}
	return raw.(*entryGate)
}

// Acquire takes one of the entry's concurrent run slots until release is called.
func (l *EntryLimiter) Acquire(ctx context.Context, p Endpoint) (func(), error) {
	gate := l.gate(p)
	if gate == nil {
		return func() {}, nil
	}
	select {
	case gate.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() {
		once.Do(func() { <-gate.sem })
	}, nil
}

// Pace waits for the entry's next request slot. Browser traffic is paced
// separately, per dial, by browserBridge.
func (l *EntryLimiter) Pace(ctx context.Context, p Endpoint) error {
	gate := l.gate(p)
	if gate == nil {
		return nil
	}
	gate.mu.Lock()
	now := time.Now()
	slot := gate.nextAllowed
	if slot.Before(now) {
		slot = now
	}
	gate.nextAllowed = slot.Add(gate.interval)
	gate.mu.Unlock()
	wait := slot.Sub(now)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
