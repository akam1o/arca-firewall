//go:build linux

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerUIDReadsSocketCredentials(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "arca-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "peer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	uid, known, err := peerUID(server)
	if err != nil || !known || uid != uint32(os.Getuid()) {
		t.Fatalf("peerUID = %d known=%v err=%v, want %d", uid, known, err, os.Getuid())
	}

	// A connection without credentials is an error, never an unknown peer.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, _, err := peerUID(a); err == nil {
		t.Fatal("peerUID accepted a connection without credentials")
	}
}
