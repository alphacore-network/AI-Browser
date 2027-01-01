package ipacceptance

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/caller"
)

func TestEmptyEvidenceHasSameRepresentationForRootAndPartner(t *testing.T) {
	for _, checks := range [][]Check{nil, {}} {
		root := ChecksForCaller(caller.WithContext(context.Background(), caller.Root(1)), checks)
		partner := ChecksForCaller(caller.WithContext(context.Background(), caller.Operator(&caller.PoolScope{PoolID: 7})), checks)
		if !reflect.DeepEqual(root, partner) {
			t.Fatal("an access projection changed empty canonical evidence")
		}
	}
}

func TestInternalClassifierProjectionCannotLeakFactsOrDerivedVerdict(t *testing.T) {
	result := goodResult()
	for i := range result.Checks {
		if result.Checks[i].Name == "ipapi-is" {
			yes := true
			result.Checks[i].Hosting = &yes
			result.Checks[i].City = "internal-source-city"
			result.Checks[i].Evidence = "internal-source-evidence"
			result.Checks[i].State, result.Checks[i].Reason = "fail", "proxy_or_hosting_flag"
		}
	}
	finished := time.Now().UTC()
	run := Run{Address: "8.8.8.8", Profile: Profile, Status: "completed", Verdict: "fail", FinishedAt: &finished,
		Result: &result, Candidate: &Candidate{CountryCode: "SG"}}
	before, _ := json.Marshal(run)
	for _, identity := range []caller.Caller{caller.Root(1), nil} {
		ctx := caller.WithContext(context.Background(), identity)
		if projected := runForCaller(ctx, run); !reflect.DeepEqual(projected, run) {
			t.Fatal("internal evidence changed")
		}
	}
	for _, identity := range []caller.Caller{caller.Operator(&caller.PoolScope{PoolID: 7}), caller.User(9)} {
		ctx := caller.WithContext(context.Background(), identity)
		projected := runForCaller(ctx, run)
		if projected.Verdict != "pass" || projected.Result.Assessment.Coverage != 100 || projected.Result.Assessment.Score == nil || *projected.Result.Assessment.Score != 100 {
			t.Fatal("visible alternative evidence was lost or restricted adverse evidence affected the projection")
		}
		for _, c := range projected.Result.Checks {
			if c.Name == "ipapi-is" && (c.State != "review" || c.Reason != "provider_internal_use_only" || c.Hosting != nil || c.Proxy != nil || c.City != "") {
				t.Fatal("restricted classifier fields leaked")
			}
		}
		raw, _ := json.Marshal(projected)
		if strings.Contains(string(raw), "internal-source-") {
			t.Fatal("restricted details leaked through serialized output")
		}
		if !SourceVisible(ctx, "proxycheck.io") || SourceVisible(ctx, "ipapi.is") {
			t.Fatal("source access boundary is inconsistent")
		}
	}
	after, _ := json.Marshal(run)
	if string(before) != string(after) {
		t.Fatal("partner projection mutated canonical data")
	}
}
