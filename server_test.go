package main

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

// freePort returns a loopback address whose port is free right now.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestStartServesEveryRoute(t *testing.T) {
	o1, o2 := newOrigin(t), newOrigin(t)
	e1, e2 := newEdge(t, o1, "service-auth"), newEdge(t, o2, "service-auth")
	routes := []route{
		{listen: "127.0.0.1:0", upstream: mustParse(t, e1.URL+"/api"), clientID: testClientID, secret: testSecret},
		{listen: "127.0.0.1:0", upstream: mustParse(t, e2.URL+"/api"), clientID: testClientID, secret: testSecret},
	}
	rs, err := start(routes, settings{logRequests: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(rs) })

	if len(rs) != 2 {
		t.Fatalf("started %d servers, want 2", len(rs))
	}
	if rs[0].ln.Addr().String() == rs[1].ln.Addr().String() {
		t.Fatal("both routes were given the same port")
	}
	for i, rn := range rs {
		got := decodeEcho(t, do(t, http.MethodGet, "http://"+rn.ln.Addr().String()+"/echo", nil, nil))
		if got.Host != routes[i].upstream.Host {
			t.Errorf("route %d reached %s, want %s", i+1, got.Host, routes[i].upstream.Host)
		}
		if v := got.Header.Values(clientIDHeader); len(v) != 1 || v[0] != testClientID {
			t.Errorf("route %d sent %s = %v, want [%s]", i+1, clientIDHeader, v, testClientID)
		}
	}
	if n := o1.hits.Load(); n != 1 {
		t.Errorf("first origin was hit %d times, want 1", n)
	}
	if n := o2.hits.Load(); n != 1 {
		t.Errorf("second origin was hit %d times, want 1", n)
	}
}

func TestStartReleasesListenersOnFailure(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	first := freePort(t)

	routes := []route{
		{listen: first, upstream: mustParse(t, "https://a.example.com"), clientID: "id", secret: "s"},
		{listen: blocker.Addr().String(), upstream: mustParse(t, "https://b.example.com"), clientID: "id", secret: "s"},
	}
	rs, err := start(routes, settings{})
	if err == nil {
		stop(rs)
		t.Fatal("start succeeded although the second port is taken")
	}
	if !strings.Contains(err.Error(), blocker.Addr().String()) {
		t.Errorf("error = %v, want it to name the busy address", err)
	}

	again, err := net.Listen("tcp", first)
	if err != nil {
		t.Fatalf("the first route's port was not released: %v", err)
	}
	again.Close()
}

func TestStopEndsEveryListener(t *testing.T) {
	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	rs, err := start([]route{
		{listen: "127.0.0.1:0", upstream: mustParse(t, e.URL+"/api"), clientID: testClientID, secret: testSecret},
	}, settings{})
	if err != nil {
		t.Fatal(err)
	}
	addr := rs[0].ln.Addr().String()
	resp, err := testClient().Get("http://" + addr + "/echo")
	if err != nil {
		t.Fatalf("request before stop: %v", err)
	}
	resp.Body.Close()

	stop(rs)

	if _, err := testClient().Get("http://" + addr + "/echo"); err == nil {
		t.Error("the listener still answers after stop")
	}
}
