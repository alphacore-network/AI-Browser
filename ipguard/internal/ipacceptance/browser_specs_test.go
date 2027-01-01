package ipacceptance

import (
	"slices"
	"testing"
	"time"
)

func TestShopifyBrowserSpecAndAllowedHosts(t *testing.T) {
	specs := BrowserCheckSpecs()
	var shopify *BrowserCheckSpec
	artifactCount := 0
	for i := range specs {
		if specs[i].ArtifactAllowed {
			artifactCount++
		}
		if specs[i].Name == "shopify_browser" {
			shopify = &specs[i]
		}
	}
	if artifactCount != MaxBrowserArtifacts {
		t.Fatalf("MaxBrowserArtifacts=%d does not match artifact-eligible spec count=%d", MaxBrowserArtifacts, artifactCount)
	}
	if shopify == nil {
		t.Fatal("shopify_browser missing from BrowserCheckSpecs")
	}
	if shopify.Core || shopify.Group != "ecommerce" || !shopify.ArtifactAllowed || shopify.EvidenceKey != "shopify" {
		t.Fatalf("unexpected shopify_browser spec: %+v", *shopify)
	}
	wantHosts := []string{"shopify.com", "accounts.shopify.com", "cdn.shopify.com", "shopifycdn.com", "hcaptcha.com", "challenges.cloudflare.com"}
	for _, h := range wantHosts {
		if !slices.Contains(shopify.AllowedHosts, h) {
			t.Errorf("shopify_browser AllowedHosts missing %q", h)
		}
		if !browserHost(h) {
			t.Errorf("browserHost(%q) returned false", h)
		}
	}
	if !isBrowserCheck("shopify_browser") || !isAllowedArtifactName("shopify_browser") {
		t.Fatal("shopify_browser must be recognized as a valid browser check and artifact")
	}

	// Verify DeriveAttributesFromChecks & Validate handle shopify_browser
	now := time.Now().UTC()
	attrs := DeriveAttributesFromChecks([]Check{{
		Name:      "shopify_browser",
		State:     "pass",
		CheckedAt: now,
		Evidence:  "shopify=ready",
	}})
	if attrs == nil || attrs.ShopifyStatus != "ready" || attrs.PlatformChecks["shopify"] != "ready" {
		t.Fatalf("unexpected derived Shopify attributes: %+v", attrs)
	}
	if err := attrs.Validate(); err != nil {
		t.Fatalf("derived Shopify attributes failed Validate(): %v", err)
	}
}
