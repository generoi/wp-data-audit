package browser

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"testing"
)

// A real Chrome loads a page that sets one cookie in its answer and one from
// a script: both are held. Skipped where there's no Chrome.
func TestVisit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "server_set", Value: "1", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><script>document.cookie = "script_set=1; path=/";</script></html>`))
	}))
	defer srv.Close()
	cookies, err := Visit(context.Background(), srv.URL+"/")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("no Chrome:", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cookies {
		if c.Domain != "127.0.0.1" {
			t.Errorf("%s on %q, want 127.0.0.1", c.Name, c.Domain)
		}
		names = append(names, c.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"script_set", "server_set"}) {
		t.Fatalf("cookies %v", names)
	}
}
