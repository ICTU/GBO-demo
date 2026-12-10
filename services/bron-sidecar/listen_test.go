package main

import (
	"net"
	"testing"
)

func TestListenBindsOnlyTheNamedHosts(t *testing.T) {
	listeners, err := listen("127.0.0.1", "0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(listeners)
	if len(listeners) != 1 {
		t.Fatalf("got %d listeners, want 1", len(listeners))
	}
	if host, _, _ := net.SplitHostPort(listeners[0].Addr().String()); host != "127.0.0.1" {
		t.Fatalf("bound to %s, want 127.0.0.1", host)
	}
}

func TestListenWithoutHostsBindsEveryInterface(t *testing.T) {
	listeners, err := listen("", "0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(listeners)
	if ip := listeners[0].Addr().(*net.TCPAddr).IP; !ip.IsUnspecified() {
		t.Fatalf("bound to %s, want every interface", ip)
	}
}

// A host that does not resolve must fail the start, not fall back to every
// interface.
func TestListenRefusesAnUnresolvableHost(t *testing.T) {
	listeners, err := listen("127.0.0.1, sidecar.invalid", "0")
	if err == nil {
		closeAll(listeners)
		t.Fatal("want an error for a host that does not resolve")
	}
}

func closeAll(listeners []net.Listener) {
	for _, ln := range listeners {
		_ = ln.Close()
	}
}
