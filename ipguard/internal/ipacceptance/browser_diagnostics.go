package ipacceptance

import (
	"slices"
	"strings"
	"sync"
)

// One recorder belongs to one fixed candidate/browser invocation. Only named
// destination classes and controlled codes cross into stored evidence.
type browserFailures struct {
	mu sync.Mutex
	js []Diagnostic
}

func (f *browserFailures) record(host string, err error) {
	if !strings.EqualFold(host, "js.stripe.com") {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d := proxyDiagnostic(err)
	if len(f.js) < 4 && !slices.Contains(f.js, d) {
		f.js = append(f.js, d)
	}
}

func (f *browserFailures) apply(result BrowserResult) BrowserResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range result.Checks {
		c := &result.Checks[i]
		if c.Name != "stripe_checkout" {
			continue
		}
		c.Diagnostics = append(append([]Diagnostic{}, f.js...), c.Diagnostics...)
		if len(c.Diagnostics) > 16 {
			c.Diagnostics = c.Diagnostics[:16]
		}
		// A successful real form wins over transient failed connections. A tool
		// refusal or unconfirmed test mode remains unresolved, never an IP fault.
		if c.State == "review" && len(f.js) > 0 && c.Reason == "stripe_checkout_frame_unconfirmed" {
			c.State, c.Reason = "fail", "stripe_checkout_connection_failed"
		}
	}
	return result
}
