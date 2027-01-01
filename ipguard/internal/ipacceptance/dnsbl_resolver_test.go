package ipacceptance

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// blocklistServer answers like a blocklist's own name server: authoritative,
// no recursion, one listed name.
func blocklistServer(t *testing.T, listed string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, Authoritative: true}, Questions: m.Questions}
			if q.Name.String() != listed+"." {
				reply.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}},
				}}
			}
			if raw, err := reply.Pack(); err == nil {
				_, _ = conn.WriteTo(raw, peer)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNSBLAsksTheListsOwnServers(t *testing.T) {
	const zone = "list.invalid"
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // receives, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	d := &dnsblLookup{servers: map[string]nameServers{zone: {
		addrs:   []string{dead.LocalAddr().String(), blocklistServer(t, "8.8.8.8."+zone)},
		expires: time.Now().Add(time.Hour),
	}}}
	ips, err := d.lookup(context.Background(), "8.8.8.8."+zone, zone)
	if err != nil || !slices.Equal(ips, []string{"127.0.0.2"}) {
		t.Fatalf("listed address: %v %v", ips, err)
	}
	if ips, err = d.lookup(context.Background(), "1.1.1.1."+zone, zone); len(ips) != 0 || !isNXDomain(err) {
		t.Fatalf("unlisted address: %v %v", ips, err)
	}
}

func TestRetiredTierRunKeepsItsStoredVerdict(t *testing.T) {
	finished := time.Now().UTC()
	run := assessedRun(Run{Address: "8.8.8.8", Profile: "claude-anthropic-api-v1", Tier: "claude_api", Status: "completed",
		Verdict: "review", FinishedAt: &finished, Result: &Result{Checks: []Check{facts("short_stream", "review", "stream_target_unavailable")}}})
	if run.Verdict != "review" || run.Result.Assessment != nil {
		t.Fatalf("old run was judged again: %+v", run)
	}
}
