package ipacceptance

// MaxBrowserArtifacts bounds the number of PNG screenshots accepted per run
// (every artifact-eligible browser check across core + extended suites).
const MaxBrowserArtifacts = 22

// BrowserCheckSpec declares the contract, business group, and bridge-allowed
// root domains for a browser-executed check (Single Source of Truth).
type BrowserCheckSpec struct {
	Name             string
	Core             bool
	Group            string
	ArtifactAllowed  bool
	ArtifactRequired bool // required when Check.State == "pass"
	EvidenceKey      string
	AllowedHosts     []string
}

var browserCheckRegistry = []BrowserCheckSpec{
	// Core browser checks (scored inside the acceptance checklist)
	{Name: "google_browser", Core: true, Group: "core", ArtifactAllowed: true, ArtifactRequired: true},
	{Name: "google_region", Core: true, Group: "core", ArtifactAllowed: false, ArtifactRequired: false},
	{Name: "iprisk_environment", Core: true, Group: "core", ArtifactAllowed: true, ArtifactRequired: false},
	{Name: "stripe_checkout", Core: true, Group: "core", ArtifactAllowed: true, ArtifactRequired: true},

	// Extended browser risk-control checks (populate IPAttributes without changing 100-pt core weights)
	{
		Name: "claude_web", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "claude_web",
		AllowedHosts: []string{"claude.ai", "anthropic.com"},
	},
	{
		Name: "chatgpt_web", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "chatgpt_web",
		AllowedHosts: []string{"chatgpt.com", "oaistatic.com", "oaiusercontent.com", "openai.com"},
	},
	{
		Name: "ipinfo_cv_claude", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "ipinfo_cv",
		AllowedHosts: []string{"ipinfo.cv", "api.ip.sb", "browserleaks.org"},
	},
	{
		// The page traces every Anthropic domain itself, so blocking one here would read as an IP fault.
		Name: "cleanip_claude", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "cleanip",
		AllowedHosts: []string{
			"cleanip.io", "cleanipcdn.com", "www.cloudflare.com",
			"claude.com", "claudeusercontent.com", "claude.app", "clau.de", "claude.dev", "claude.site",
			"claudeacademy.com", "claude.new", "antspace.dev", "claudepages.dev", "claudestudio.com",
			"anthropic.auth0.com", "withpersona.com", "yoti.com",
		},
	},
	{
		Name: "youtube_browser", Core: false, Group: "social", ArtifactAllowed: true, EvidenceKey: "youtube",
		AllowedHosts: []string{"youtube.com", "ytimg.com", "googlevideo.com", "ggpht.com"},
	},
	{
		Name: "google_scholar", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "scholar",
		AllowedHosts: []string{"scholar.google.com"},
	},
	{
		Name: "reddit_browser", Core: false, Group: "social", ArtifactAllowed: true, EvidenceKey: "reddit",
		AllowedHosts: []string{"reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"},
	},
	{
		Name: "perplexity_browser", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "perplexity",
		AllowedHosts: []string{"perplexity.ai", "pplx.ai"},
	},
	{
		Name: "tiktok_browser", Core: false, Group: "social", ArtifactAllowed: true, EvidenceKey: "tiktok",
		AllowedHosts: []string{"tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com"},
	},
	{
		Name: "amazon_browser", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "amazon",
		AllowedHosts: []string{"amazon.com", "ssl-images-amazon.com", "media-amazon.com", "awswaf.com"},
	},
	{
		Name: "gemini_browser", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "gemini",
		AllowedHosts: []string{"gemini.google.com", "bard.google.com"},
	},
	{
		Name: "github_browser", Core: false, Group: "ai", ArtifactAllowed: true, EvidenceKey: "github",
		AllowedHosts: []string{"github.com", "githubassets.com", "githubusercontent.com"},
	},
	{
		Name: "x_browser", Core: false, Group: "social", ArtifactAllowed: true, EvidenceKey: "x",
		AllowedHosts: []string{"x.com", "twitter.com", "twimg.com", "t.co"},
	},
	{
		Name: "instagram_browser", Core: false, Group: "social", ArtifactAllowed: true, EvidenceKey: "instagram",
		AllowedHosts: []string{"instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com"},
	},
	{
		Name: "etsy_datadome", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "etsy",
		AllowedHosts: []string{"etsy.com", "etsystatic.com", "captcha-delivery.com", "datadome.co"},
	},
	{
		Name: "apple_akamai", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "apple",
		AllowedHosts: []string{"apple.com", "cdn-apple.com", "mzstatic.com"},
	},
	{
		Name: "walmart_human", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "walmart",
		AllowedHosts: []string{"walmart.com", "walmartimages.com", "px-cdn.net", "perimeterx.net", "px-cloud.net"},
	},
	{
		Name: "paypal_browser", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "paypal",
		AllowedHosts: []string{"paypal.com", "paypalobjects.com"},
	},
	{
		Name: "shopify_browser", Core: false, Group: "ecommerce", ArtifactAllowed: true, EvidenceKey: "shopify",
		AllowedHosts: []string{"shopify.com", "accounts.shopify.com", "cdn.shopify.com", "shopifycdn.com", "hcaptcha.com", "challenges.cloudflare.com"},
	},
}

func BrowserCheckSpecs() []BrowserCheckSpec {
	out := make([]BrowserCheckSpec, len(browserCheckRegistry))
	copy(out, browserCheckRegistry)
	return out
}

func browserSpecAllowedRoots() []string {
	seen := map[string]bool{}
	out := make([]string, 0, 48)
	for _, spec := range browserCheckRegistry {
		for _, host := range spec.AllowedHosts {
			if host != "" && !seen[host] {
				seen[host] = true
				out = append(out, host)
			}
		}
	}
	return out
}

func coreBrowserChecks() []string {
	out := make([]string, 0, 5)
	for _, spec := range browserCheckRegistry {
		if spec.Core {
			out = append(out, spec.Name)
		}
	}
	return out
}

func extendedBrowserChecks() []string {
	out := make([]string, 0, 19)
	for _, spec := range browserCheckRegistry {
		if !spec.Core {
			out = append(out, spec.Name)
		}
	}
	return out
}

func isCoreBrowserCheck(name string) bool {
	for _, spec := range browserCheckRegistry {
		if spec.Core && spec.Name == name {
			return true
		}
	}
	return false
}

func isBrowserCheck(name string) bool {
	for _, spec := range browserCheckRegistry {
		if spec.Name == name {
			return true
		}
	}
	return false
}

func isAllowedArtifactName(name string) bool {
	for _, spec := range browserCheckRegistry {
		if spec.Name == name {
			return spec.ArtifactAllowed
		}
	}
	return false
}

func isRequiredPassArtifact(name string) bool {
	for _, spec := range browserCheckRegistry {
		if spec.Name == name {
			return spec.ArtifactRequired
		}
	}
	return false
}
