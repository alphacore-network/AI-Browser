package ipacceptance

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCandidateConnectPreservesProxyResponseWithoutCredentials(t *testing.T) {
	for _, status := range []int{407, 502} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect || r.Host != "js.stripe.com:443" {
					t.Errorf("unexpected request: %s %s", r.Method, r.Host)
				}
				if r.Header.Get("Proxy-Authorization") == "" {
					t.Error("proxy authentication was not sent")
				}
				w.WriteHeader(status)
			}))
			defer server.Close()
			host, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			n, _ := strconv.Atoi(port)
			_, err := candidateDial(context.Background(), Endpoint{Protocol: "http", Host: host, Port: n, Username: "fixture-user", Password: "must-not-leak"}, "js.stripe.com:443")
			if err == nil {
				t.Fatal("failed CONNECT accepted")
			}
			d := proxyDiagnostic(err)
			if d.HTTPStatus != status || d.Stage != "proxy_connect_response" || d.State != "fail" {
				t.Fatalf("lost proxy response: %+v", d)
			}
			raw, _ := json.Marshal(d)
			if strings.Contains(string(raw)+err.Error(), "must-not-leak") || strings.Contains(string(raw), "js.stripe.com") {
				t.Fatal("diagnostic exposed endpoint data")
			}
		})
	}
}

func TestCandidateSOCKSRemoteCloseAfterAuthentication(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		read := func(n int) ([]byte, error) { b := make([]byte, n); _, e := io.ReadFull(conn, b); return b, e }
		greeting, err := read(2)
		if err == nil {
			_, err = read(int(greeting[1]))
		}
		if err == nil {
			_, err = conn.Write([]byte{5, 2})
		}
		if err != nil {
			done <- err
			return
		}
		auth, err := read(2)
		if err == nil {
			_, err = read(int(auth[1]))
		}
		if err != nil {
			done <- err
			return
		}
		password, err := read(1)
		if err == nil {
			_, err = read(int(password[0]))
		}
		if err == nil {
			_, err = conn.Write([]byte{1, 0})
		}
		if err != nil {
			done <- err
			return
		}
		header, err := read(4)
		if err == nil && header[3] == 3 {
			n, e := read(1)
			err = e
			if err == nil {
				_, err = read(int(n[0]) + 2)
			}
		} else if err == nil {
			err = errors.New("expected remote DNS CONNECT")
		}
		// Match the real failed route: successful auth, then close before any
		// SOCKS CONNECT reply. No destination or external service is contacted.
		done <- err
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	n, _ := strconv.Atoi(port)
	_, err = candidateDial(context.Background(), Endpoint{Protocol: "socks5h", Host: host, Port: n, Username: "fixture-user", Password: "must-not-leak"}, "js.stripe.com:443")
	if err == nil {
		t.Fatal("closed handshake accepted")
	}
	d := proxyDiagnostic(err)
	if d.Stage != "proxy_socks_connect" || d.Reason != "peer_closed_connection" {
		t.Fatalf("handshake misclassified: %+v", d)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

func TestBrowserFailureRequiresMatchingDestinationAndDoesNotOverrideSuccessOrRefusal(t *testing.T) {
	f := &browserFailures{}
	f.record("unrelated.example", io.EOF)
	input := BrowserResult{Checks: []Check{
		facts("stripe_checkout", "review", "stripe_checkout_frame_unconfirmed"),
	}}
	if got := f.apply(input); got.Checks[0].State != "review" {
		t.Fatal("unrelated connection changed checkout verdict")
	}
	f.record("js.stripe.com", proxyFailure("proxy_socks_connect", io.EOF))
	got := f.apply(input)
	for _, c := range got.Checks {
		if c.State != "fail" || len(c.Diagnostics) == 0 || c.Diagnostics[0].Reason != "peer_closed_connection" {
			t.Fatalf("confirmed failed route left ambiguous: %+v", c)
		}
	}
	for _, c := range []Check{
		facts("stripe_checkout", "pass", ""),
		facts("stripe_checkout", "review", "stripe_demo_input_not_ready"),
		facts("stripe_checkout", "review", "stripe_checkout_test_mode_unconfirmed"),
	} {
		got := f.apply(BrowserResult{Checks: []Check{c}}).Checks[0]
		if got.State != c.State || got.Reason != c.Reason {
			t.Fatalf("success/tool refusal/test-mode uncertainty overwritten: %+v", got)
		}
	}
}
