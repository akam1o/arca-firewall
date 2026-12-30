package threatfeed

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseIPAndCIDRFeed(t *testing.T) {
	data := []byte("# comment\n\n192.0.2.10\n198.51.100.0/24 # inline\n2001:db8::1\n2001:db8:10::/64 ; comment\n192.0.2.10\n")
	got, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.10", "198.51.100.0/24", "2001:db8:10::/64", "2001:db8::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, bad := range [][]byte{[]byte("# only comments\n"), []byte("192.0.2.10\nnot-an-ip\n"), []byte("192.0.2.0/33\n")} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("expected parse failure for %q", bad)
		}
	}
}

func TestFetchHTTPAndFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "nope", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("203.0.113.5\n203.0.113.0/25\n"))
	}))
	defer srv.Close()
	data, err := Fetch(srv.URL + "/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := Parse(data)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected entries %v err %v", entries, err)
	}
	if _, err := Fetch(srv.URL + "/fail"); err == nil {
		t.Fatal("expected HTTP failure")
	}
	path := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{path, "file://" + path} {
		data, err := Fetch(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		entries, err := Parse(data)
		if err != nil || len(entries) != 1 || entries[0] != "192.0.2.0/24" {
			t.Fatalf("%s: unexpected %v %v", src, entries, err)
		}
	}
}
