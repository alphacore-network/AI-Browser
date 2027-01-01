package ipacceptance

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/caller"
)

func TestUnansweredIndependentTestsCannotBeDeduplicated(t *testing.T) {
	for _, name := range []string{"exit_before", "exit_after", "ipwho", "google_browser", "google_region", "stripe_api", "stripe_checkout", "iprisk_environment"} {
		t.Run(name, func(t *testing.T) {
			r := alternativeReputationResult()
			for i := range r.Checks {
				c := &r.Checks[i]
				if c.Name == name {
					c.State, c.Reason = "review", "test_unanswered"
				}
				// An independent failure must not conceal the unanswered test.
				if c.Name == "stripe_checkout" && name != "stripe_checkout" {
					c.State, c.Reason = "fail", "stripe_page_connection_failed"
				}
			}
			a := Assess(r.Checks, "8.8.8.8", time.Now())
			if a.Coverage == 100 || a.TypeCoverage == 100 || a.Score != nil {
				t.Fatalf("unanswered %s was hidden by another result: %+v", name, a)
			}
		})
	}
}

func TestCurrentRunVerdictUsesTheSamePolicyAsItsAssessment(t *testing.T) {
	r := alternativeReputationResult()
	finished := time.Now().UTC()
	run := Run{Address: "8.8.8.8", Profile: Profile, Status: "completed", Verdict: "review", FinishedAt: &finished,
		Result: &r, Candidate: &Candidate{CountryCode: "SG"}}
	projected := assessedRun(run)
	if projected.Verdict != "pass" || projected.Result.Assessment.State != "checked" || len(projected.Result.Assessment.PendingChecks) != 3 {
		t.Fatalf("current verdict contradicts current assessment or collection gaps disappeared: %+v", projected)
	}
	if run.Verdict != "review" || run.Result.Assessment != nil {
		t.Fatal("read-time projection changed stored input")
	}
}

func TestPrivateClassifierDoesNotInfluencePublicScoreAndUniqueGapsStayUnknown(t *testing.T) {
	ctx := caller.WithContext(context.Background(), caller.User(9))
	r := goodResult()
	finished := time.Now().UTC()
	project := func() Run {
		return runForCaller(ctx, Run{Address: "8.8.8.8", Profile: Profile, Status: "completed", FinishedAt: &finished,
			Result: &r, Candidate: &Candidate{CountryCode: "SG"}})
	}
	before := project()
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.Name == "ipapi-is" {
			yes := true
			c.Hosting, c.Proxy, c.VPN = &yes, &yes, &yes
			c.CountryCode, c.City = "TH", "hidden-city"
			c.State = "fail"
		}
	}
	if !reflect.DeepEqual(before, project()) {
		t.Fatal("a hidden source changed the public projection or derived score")
	}
	for i := range r.Checks {
		if r.Checks[i].Name == "proxycheck" {
			r.Checks[i].Scraper = nil
		}
	}
	missing := project()
	if missing.Verdict != "review" || missing.Result.Assessment.Score != nil || missing.Result.Assessment.Coverage == 100 {
		t.Fatal("public projection filled a unique missing type from the private source")
	}
}
