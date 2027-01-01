package ipacceptance

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type acceptanceTransport func(*http.Request) (*http.Response, error)

func (f acceptanceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFullRunnerRecordsUnexecutedChecksAfterExitMismatch(t *testing.T) {
	calls := 0
	r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"1.1.1.1"}`))}, nil
		})}, nil
	}}
	result, artifacts := r.Execute(context.Background(), Work{Address: "8.8.8.8", Profile: Profile})
	if calls != 1 || len(artifacts) != 0 || len(result.Checks) != len(requiredChecks()) || result.Checks[0].State != "fail" {
		t.Fatalf("mismatched exit continued or lost checklist rows: %+v", result)
	}
	for _, check := range result.Checks[1:] {
		if check.State != "review" || check.Reason != "exit_prerequisite_incomplete" {
			t.Fatalf("unexecuted check was called a pass: %+v", check)
		}
	}
}

func TestRunnerLightUsesOnlyExitAndStripe(t *testing.T) {
	var hosts []string
	r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			hosts = append(hosts, req.URL.Hostname())
			status, body := 200, `{"ip":"9.9.9.9"}`
			if req.URL.Hostname() == "api.stripe.com" {
				status, body = 404, ""
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}, nil
	}}
	result, artifacts := r.Execute(context.Background(), Work{Address: "9.9.9.9", CountryCode: "SG", Profile: LightProfile})
	if strings.Join(hosts, ",") != "api.ipify.org,api.stripe.com,api.ipify.org" || len(artifacts) != 0 || EvaluateProfile(result, "9.9.9.9", "SG", LightProfile) != "pass" {
		t.Fatalf("unexpected light execution: hosts=%v result=%+v", hosts, result)
	}
	if Evaluate(result, "9.9.9.9", "SG") != "review" {
		t.Fatal("light evidence approved full acceptance")
	}
}

func TestExitReadRetriesOnlyTransportFailuresOnTheSameEndpoint(t *testing.T) {
	endpoint := Endpoint{Managed: true, Protocol: "socks5", Host: "home-proxy", Port: 1055}
	calls := 0
	r := Runner{Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
		if p != endpoint {
			t.Fatal("exit retry changed its assigned endpoint")
		}
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != "GET" || req.URL.String() != "https://api.ipify.org?format=json" {
				t.Fatal("retry escaped the fixed read-only probe")
			}
			if calls < 3 {
				return nil, &net.OpError{Op: "socks connect", Net: "tcp", Err: errors.New("general SOCKS server failure")}
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"9.9.9.9"}`))}, nil
		})}, nil
	}}
	check := r.exit(context.Background(), Work{Address: "9.9.9.9", Endpoint: endpoint}, "exit_before")
	if check.State != "pass" || calls != 3 || check.Evidence != "transport_attempts=3" {
		t.Fatalf("unexpected recovery: calls=%d check=%+v", calls, check)
	}
}

func TestExitReadDoesNotRetryWrongIPOrPermanentResponses(t *testing.T) {
	for _, value := range []struct {
		status int
		body   string
		state  string
	}{
		{200, `{"ip":"8.8.8.8"}`, "fail"}, {200, `invalid-json`, "review"}, {403, `forbidden`, "review"}, {429, `limited`, "review"},
	} {
		calls := 0
		r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: value.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(value.body))}, nil
			})}, nil
		}}
		check := r.exit(context.Background(), Work{Address: "9.9.9.9"}, "exit_before")
		if calls != 1 || check.State != value.state {
			t.Fatalf("permanent result retried: calls=%d check=%+v", calls, check)
		}
	}
}

func TestRunnerMissingPrimaryKeyDoesNotQueryProvider(t *testing.T) {
	r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		t.Fatal("missing key made an external request")
		return nil, ErrInvalid
	}}
	c := r.classification(context.Background(), Work{Address: "9.9.9.9"}, "ip-api")
	if c.State != "review" || c.Reason != "primary_provider_key_missing" {
		t.Fatalf("unexpected result: %+v", c)
	}
}

func TestBrowserTargetsAreLimited(t *testing.T) {
	for _, host := range []string{"js.stripe.com", "www.google.com", "api.ipify.org"} {
		if !browserHost(host) {
			t.Errorf("required host refused: %s", host)
		}
	}
	for _, host := range []string{"stripe.com.attacker.example", "localhost", "169.254.169.254", "attacker.example"} {
		if browserHost(host) {
			t.Errorf("unexpected host allowed: %s", host)
		}
	}
}

func TestStripeDiagnosticsDistinguishTLSAndHTTPWithoutRawErrors(t *testing.T) {
	for _, status := range []int{404, 403, 429} {
		r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
			})}, nil
		}}
		c := r.stripeAPI(context.Background(), Work{})
		if len(c.Diagnostics) != 1 || c.Diagnostics[0].HTTPStatus != status || (status == 404 && c.State != "pass") || (status == 403 && c.Reason != "stripe_access_denied") || (status == 429 && c.State != "review") {
			t.Fatalf("HTTP distinction lost: %+v", c)
		}
	}
	if transportErrorCode(errors.New("sensitive credential")) != "transport_failed" || transportErrorCode(io.EOF) != "peer_closed_connection" {
		t.Fatal("transport error leaked or lost classification")
	}
}
