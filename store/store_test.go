package store

import (
	"strings"
	"testing"

	audit "github.com/generoi/wp-data-audit"
)

// Accepted flags read back with their scope, and list per scope.
func TestDecisionsText(t *testing.T) {
	s := Store{Root: t.TempDir()}
	k := Key{Site: "site", Env: "production"}
	err := s.SaveReport(k, audit.Report{Flags: []audit.Flag{
		{ID: "user:1:a", Kind: audit.KindUser, Message: "account", Untrusted: "user 1"},
		{ID: "content:b", Kind: audit.KindContent, Message: "iframe", Untrusted: "www.youtube.com"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(k, []string{"user:1:a"}, "staff", "me", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(k, []string{"content:b"}, "video", "me", true); err != nil {
		t.Fatal(err)
	}
	ds, err := s.Decisions(k)
	if err != nil || len(ds) != 2 || ds[0].Everywhere || !ds[1].Everywhere {
		t.Fatalf("decisions %+v %v", ds, err)
	}
	text := DecisionsText("site @production", ds)
	site, every, _ := strings.Cut(text, "every site")
	if !strings.Contains(site, "user:1:a") || !strings.Contains(every, "content:b") || !strings.Contains(every, "was: iframe: www.youtube.com") {
		t.Fatalf("text:\n%s", text)
	}
}

// A pinned accept stores ID@Pin, replaces an unpinned accept of the same
// value, and refuses a flag without a pin.
func TestAcceptPinned(t *testing.T) {
	s := Store{Root: t.TempDir()}
	k := Key{Site: "site", Env: "production"}
	err := s.SaveReport(k, audit.Report{Flags: []audit.Flag{
		{ID: "content:b", Kind: audit.KindContent, Message: "iframe", Untrusted: "video.example", Pin: "p1"},
		{ID: "user:1:a", Kind: audit.KindUser, Message: "account", Untrusted: "user 1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(k, []string{"content:b"}, "video", "me", false); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptPinned(k, []string{"content:b"}, "old recipes only", "me"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Accepted(k)
	if err != nil || !got["content:b@p1"] || got["content:b"] {
		t.Fatalf("accepted %v %v", got, err)
	}
	if err := s.AcceptPinned(k, []string{"user:1:a"}, "x", "me"); err == nil {
		t.Error("a user flag was accepted pinned")
	}
}

// A stale plugin can be accepted everywhere (its ID is the same on every
// site); a site's own plugin flag can't.
func TestAcceptStalePluginEverywhere(t *testing.T) {
	s := Store{Root: t.TempDir()}
	k := Key{Site: "site", Env: "production"}
	err := s.SaveReport(k, audit.Report{Flags: []audit.Flag{
		{ID: "plugin-stale:old-helper:2017-12-20", Kind: audit.KindPlugin, Message: "no release", Untrusted: "old-helper"},
		{ID: "plugin-inactive:unused", Kind: audit.KindPlugin, Message: "inactive", Untrusted: "unused"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(k, []string{"plugin-stale:old-helper:2017-12-20"}, "works, nothing to update", "me", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(k, []string{"plugin-inactive:unused"}, "x", "me", true); err == nil {
		t.Error("an inactive plugin flag was accepted everywhere")
	}
	other, err := s.Accepted(Key{Site: "other", Env: "production"})
	if err != nil || !other["plugin-stale:old-helper:2017-12-20"] {
		t.Fatalf("other site's accepted %v %v", other, err)
	}
}
