package proxyutil

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestHTTPProxyAndUnsupportedScheme(t *testing.T) {
	proxyURL, _ := url.Parse("http://user:pass@proxy.example:8080")
	tr := &http.Transport{}
	if err := ConfigureTransportProxy(tr, proxyURL); err != nil {
		t.Fatal(err)
	}
	if got, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "x"}}); err != nil || got.String() != proxyURL.String() {
		t.Fatalf("%v %v", got, err)
	}
	if err := ConfigureTransportProxy(&http.Transport{}, &url.URL{Scheme: "ftp", Host: "x:1"}); err == nil {
		t.Fatal("ftp proxy accepted")
	}
	direct := &http.Transport{}
	if err := ConfigureTransportProxy(direct, nil); err != nil || direct.Proxy != nil || direct.DialContext != nil {
		t.Fatal("nil proxy must leave the transport alone")
	}
}

// The proxy must receive the hostname: resolving it here would leak DNS.
func TestSOCKS5SendsCredentialsAndHostnameToTheProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type seen struct{ auth, host string }
	got := make(chan seen, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		read := func(n int) []byte { b := make([]byte, n); _, _ = io.ReadFull(r, b); return b }
		read(int(read(2)[1]))
		_, _ = conn.Write([]byte{5, 2})
		user := read(int(read(2)[1]))
		pass := read(int(read(1)[0]))
		_, _ = conn.Write([]byte{1, 0})
		host := ""
		if head := read(4); head[3] == 3 {
			host = string(read(int(read(1)[0])))
		}
		read(2)
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		got <- seen{string(user) + ":" + string(pass), host}
	}()
	tr := &http.Transport{}
	if err := ConfigureTransportProxy(tr, &url.URL{Scheme: "socks5h", Host: ln.Addr().String(), User: url.UserPassword("u", "p")}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "never-resolved.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if s := <-got; s.auth != "u:p" || s.host != "never-resolved.invalid" {
		t.Fatalf("%+v", s)
	}
}
