package ipacceptance

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// dnsblLookup asks a blocklist's own name servers. Spamhaus and others refuse
// queries that arrive through a shared public resolver, which is what most hosts
// and Docker use. Only the name servers are found through the system resolver.
type dnsblLookup struct {
	mu      sync.Mutex
	servers map[string]nameServers
}

type nameServers struct {
	addrs   []string
	expires time.Time
}

const (
	dnsblServerTTL     = time.Hour
	dnsblServerTimeout = 2 * time.Second
	dnsblServerTries   = 2
)

var directDNSBL = &dnsblLookup{servers: map[string]nameServers{}}

func (d *dnsblLookup) lookup(ctx context.Context, name, zone string) ([]string, error) {
	addrs := d.nameServers(ctx, zone)
	for _, addr := range addrs[:min(len(addrs), dnsblServerTries)] {
		if ips, err := queryServer(ctx, addr, name); err == nil || isNXDomain(err) {
			return ips, err
		}
	}
	// Port 53 may be closed on this network; the shared resolver still serves most lists.
	return net.DefaultResolver.LookupHost(ctx, name+".")
}

func isNXDomain(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func queryServer(ctx context.Context, server, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsblServerTimeout)
	defer cancel()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server)
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip4", name+".")
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.Unmap().String()
	}
	return out, err
}

// nameServers finds the servers of the closest delegated parent of zone.
func (d *dnsblLookup) nameServers(ctx context.Context, zone string) []string {
	d.mu.Lock()
	cached := d.servers[zone]
	d.mu.Unlock()
	if time.Now().Before(cached.expires) {
		return cached.addrs
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var addrs []string
	for name := zone; len(addrs) == 0 && strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		records, _ := net.DefaultResolver.LookupNS(ctx, name+".")
		for _, ns := range records {
			ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", ns.Host)
			if len(ips) > 0 && PublicIP(ips[0].Unmap().String()) {
				addrs = append(addrs, netip.AddrPortFrom(ips[0].Unmap(), 53).String())
			}
			if len(addrs) == dnsblServerTries {
				break
			}
		}
	}
	if len(addrs) > 0 {
		d.mu.Lock()
		d.servers[zone] = nameServers{addrs: addrs, expires: time.Now().Add(dnsblServerTTL)}
		d.mu.Unlock()
	}
	return addrs
}
