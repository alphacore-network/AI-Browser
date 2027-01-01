package ipacceptance

import (
	"strings"
	"unicode/utf8"
)

// BrowserEnvironment is collected in the actual temporary candidate browser.
// It contains bounded network facts, not canvas/audio hashes or account data.
type BrowserEnvironment struct {
	TargetIP  string              `json:"target_ip"`
	ExitIP    string              `json:"exit_ip"`
	WebRTCIPs []string            `json:"webrtc_ips,omitempty"`
	PageURL   string              `json:"page_url"`
	Timezone  string              `json:"timezone,omitempty"`
	Language  string              `json:"language,omitempty"`
	Signals   []EnvironmentSignal `json:"signals"`
}

// BrowserRuntime records the traits the test browser itself showed to sites. It never
// affects a verdict: it tells apart a blocked address and a blocked browser.
type BrowserRuntime struct {
	BrowserVersion string         `json:"browser_version"`
	WebGLRenderer  string         `json:"webgl_renderer"`
	Page           RuntimeLocale  `json:"page"`
	Frame          *RuntimeLocale `json:"frame,omitempty"` // a cross-origin frame inside the page
	Limitations    []string       `json:"limitations"`
}

type RuntimeLocale struct {
	Timezone string `json:"timezone"`
	Locale   string `json:"locale"`
	Language string `json:"language"`
}

func (r *BrowserRuntime) Validate() error {
	texts := []string{r.BrowserVersion, r.WebGLRenderer, r.Page.Timezone, r.Page.Locale, r.Page.Language}
	if r.Frame != nil {
		texts = append(texts, r.Frame.Timezone, r.Frame.Locale, r.Frame.Language)
	}
	for _, text := range texts {
		if len(text) > 200 || !utf8.ValidString(text) || strings.ContainsAny(text, "\r\n\x00") {
			return ErrInvalid
		}
	}
	if len(r.Limitations) > 8 {
		return ErrInvalid
	}
	for _, l := range r.Limitations {
		if len(l) > 100 || !identifierPattern.MatchString(l) {
			return ErrInvalid
		}
	}
	return nil
}

type EnvironmentSignal struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

var environmentSignals = []string{"routing", "webrtc", "dns", "timezone", "language", "browser"}

const environmentPageURL = "https://iprisk.top/env"

func (e *BrowserEnvironment) Validate() error {
	if !PublicIP(e.TargetIP) || !PublicIP(e.ExitIP) || e.PageURL != environmentPageURL || len(e.Timezone) > 100 || len(e.Language) > 60 || len(e.Signals) != len(environmentSignals) || len(e.WebRTCIPs) > 8 {
		return ErrInvalid
	}
	for _, ip := range e.WebRTCIPs {
		if len(ip) < 1 || len(ip) > 64 || !identifierPattern.MatchString(ip) {
			return ErrInvalid
		}
	}
	seen := map[string]bool{}
	for _, s := range e.Signals {
		known := false
		for _, n := range environmentSignals {
			if n == s.Name {
				known = true
			}
		}
		if !known || seen[s.Name] || (s.State != "pass" && s.State != "fail" && s.State != "review") || len(s.Reason) > 100 || (s.Reason != "" && !identifierPattern.MatchString(s.Reason)) {
			return ErrInvalid
		}
		seen[s.Name] = true
	}
	return nil
}

func (e *BrowserEnvironment) verdict() string {
	if e.TargetIP != e.ExitIP {
		return "fail"
	}
	state := "pass"
	for _, s := range e.Signals {
		if s.State != "pass" {
			state = "review"
		}
		if s.State == "fail" && (s.Name == "webrtc" || s.Name == "routing") {
			return "fail"
		}
	}
	return state
}
