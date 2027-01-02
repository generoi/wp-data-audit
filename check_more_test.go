package audit

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func want(t *testing.T, got map[string]Severity, flags map[string]Severity) {
	t.Helper()
	for id, s := range flags {
		if got[id] != s {
			t.Errorf("flag %s: %q, want %q (all: %v)", id, got[id], s, slices.Sorted(maps.Keys(got)))
		}
	}
}

func onlyKind(r Report, k Kind) map[string]Severity {
	out := map[string]Severity{}
	for _, f := range r.Flags {
		if f.Kind == k {
			out[f.ID] = f.Severity
		}
	}
	return out
}

// Installed but active nowhere: remove it. Activated and deactivated since
// the last audit, per site. wordpress.org's closed and stale plugins.
func TestPlugins(t *testing.T) {
	s := site0()
	s.InstalledPlugins = []string{"akismet", "hello.php", "woocommerce", "network-only"}
	s.ActivePlugins = map[string][]string{"1": {"woocommerce/woocommerce.php"}, "network": {"network-only/n.php"}}
	prev := &Baseline{Plugins: map[string][]string{"1": {"akismet/akismet.php"}, "network": {"network-only/n.php"}}}
	in := Input{Facts: Facts{At: now, Site: s, WPOrg: map[string]WPOrgPlugin{
		"gone":   {Closed: true, Reason: "Security Issue", ClosedDate: "2025-01-01"},
		"asked":  {Closed: true, Reason: "Author Request"},
		"old":    {LastUpdated: "2022-01-01"},
		"fresh":  {LastUpdated: "2026-10-01"},
		"broken": {Err: "timeout"},
	}}, Prev: prev}
	r := Check(in).Report
	got := onlyKind(r, KindPlugin)
	want(t, got, map[string]Severity{
		"plugin-inactive:akismet": Review, "plugin-inactive:hello.php": Review,
		"plugin-activated:1:woocommerce": Review, "plugin-deactivated:1:akismet": Review,
		"plugin-closed:gone": Urgent, "plugin-closed:asked": Review, "plugin-stale:old:2022-01-01": Review,
	})
	if len(got) != 7 {
		t.Errorf("plugin flags %v", slices.Sorted(maps.Keys(got)))
	}
	if !strings.Contains(noteTexts(r), "wordpress.org couldn't be asked about 1 plugin") {
		t.Errorf("notes: %s", noteTexts(r))
	}
	// A plugin the repo declares inactive on purpose (a library) is only counted.
	in.Repo = &Repo{InactivePlugins: []string{"hello.php"}}
	r = Check(in).Report
	if _, ok := onlyKind(r, KindPlugin)["plugin-inactive:hello.php"]; ok || !strings.Contains(noteTexts(r), "1 inactive plugins the repo's data-audit.json declares") {
		t.Errorf("declared inactive: %v\n%s", onlyKind(r, KindPlugin), noteTexts(r))
	}
	in.Repo = nil
	// On a multisite, one site's switches are counted; the network's still flag.
	ms := site0()
	ms.Multisite = true
	ms.InstalledPlugins = []string{"akismet", "woocommerce", "network-only"}
	ms.ActivePlugins = map[string][]string{"1": {"woocommerce/woocommerce.php"}, "network": {"network-only/n.php"}}
	r = Check(Input{Facts: Facts{At: now, Site: ms}, Prev: &Baseline{Plugins: map[string][]string{"1": {"akismet/akismet.php"}, "network": {}}}}).Report
	got = onlyKind(r, KindPlugin)
	if _, ok := got["plugin-activated:network:network-only"]; !ok || got["plugin-activated:1:woocommerce"] != "" || got["plugin-deactivated:1:akismet"] != "" {
		t.Errorf("multisite plugin flags %v", slices.Sorted(maps.Keys(got)))
	}
	if !strings.Contains(noteTexts(r), "2 plugins switched on or off on single network sites") {
		t.Errorf("notes: %s", noteTexts(r))
	}
	// A baseline from before plugins were collected: nothing is "new" against it.
	in.Prev = &Baseline{}
	for id := range onlyKind(Check(in).Report, KindPlugin) {
		if strings.HasPrefix(id, "plugin-activated") || strings.HasPrefix(id, "plugin-deactivated") {
			t.Errorf("an old baseline made %s", id)
		}
	}
}

// Sensitive options compare by hash (role definitions and payment settings
// urgent); a cron hook the last audit didn't see stays flagged until
// accepted, also once the next baseline has it.
func TestSensitiveAndCron(t *testing.T) {
	s := site0()
	s.Sensitive = map[string]string{"user_roles": "b", "template": "t", "2:woocommerce_stripe_settings": "s", "stylesheet": "new"}
	s.Cron = map[string][]string{"1": {"evil_hook", "wp_version_check"}, "3": {"brand_new_site_hook"}}
	prev := &Baseline{
		Options:   s.Options,
		Sensitive: map[string]string{"user_roles": "a", "template": "t", "stylesheet": "old"},
		Cron:      map[string][]string{"1": {"wp_version_check"}},
	}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev})
	got := ids(r.Report)
	want(t, got, map[string]Severity{
		"sensitive:user_roles:b": Urgent, "sensitive:2:woocommerce_stripe_settings:s": Urgent,
		"sensitive:stylesheet:new": Review, "cron:1:evil_hook": Review,
	})
	for id := range got {
		if strings.Contains(id, "template") || strings.Contains(id, "brand_new_site_hook") || strings.Contains(id, "wp_version_check") {
			t.Errorf("unchanged or a new site's: %s", id)
		}
	}
	for _, f := range r.Report.Flags {
		if f.Kind == KindOption && strings.Contains(f.Untrusted, "->") && strings.HasPrefix(f.ID, "sensitive:") {
			t.Errorf("a sensitive option's value shown: %+v", f)
		}
	}
	// Next month: the baseline has the hook, but it was never accepted.
	next := Check(Input{Facts: Facts{At: now, Site: s}, Prev: r.Baseline, Policy: Policy{Pending: ids(r.Report)}})
	if ids(next.Report)["cron:1:evil_hook"] == "" {
		t.Error("an unaccepted new hook went quiet once it was in the baseline")
	}
	// A hook the site's own code names (a package's constant) is only counted.
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "vendor", "acme", "tags"), 0o755)
	os.WriteFile(filepath.Join(dir, "vendor", "acme", "tags", "Prune.php"), []byte("<?php const HOOK = 'evil_hook';"), 0o644)
	r = Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev, Repo: &Repo{Dir: dir}})
	if ids(r.Report)["cron:1:evil_hook"] != "" || !strings.Contains(noteTexts(r.Report), "1 new scheduled hooks are named in the site's own code") {
		t.Errorf("a hook the code names was flagged: %v %s", ids(r.Report), noteTexts(r.Report))
	}
}

// GitHub's outside collaborators and write deploy keys; Kinsta users who
// aren't staff (or are leavers), site users outside the client's domains,
// and extra SFTP accounts.
func TestAccess(t *testing.T) {
	a := &AccessFacts{
		GitHub: &GitHubAccess{
			Outside: []Collaborator{{Login: "contractor", Permission: "write"}},
			Keys:    []DeployKey{{ID: 1, Title: "ci", ReadOnly: true}, {ID: 2, Title: "server", Created: "2024-01-01"}},
		},
		Kinsta: &KinstaAccess{
			Users: []KinstaUser{
				{Email: "a@staff.example", Role: "company-admin", Scope: "company"},
				{Email: "left@staff.example", Role: "company-developer", Scope: "company"},
				{Email: "dev@agency-two.example", Role: "company-developer", Scope: "company"},
				{Email: "editor@client.example", Role: "site-admin", Scope: "site"},
				{Email: "someone@elsewhere.example", Role: "site-admin", Scope: "site"},
			},
			SFTP: []SFTPAccount{{Env: "live", Username: "uploader", Root: "/", Active: true, Permission: "write"}},
		},
	}
	in := Input{Facts: Facts{At: now, Access: a}, Repo: &Repo{ClientDomains: []string{"client.example"}},
		Policy: Policy{StaffDomains: []string{"staff.example"}, StaffEmails: []string{"a@staff.example"}}}
	got := ids(Check(in).Report)
	want(t, got, map[string]Severity{
		"collaborator:contractor:write": Review, "deploy-key:2": Review,
		"kinsta-user:left@staff.example:company-developer":     Review,
		"kinsta-user:dev@agency-two.example:company-developer": Review,
		"kinsta-user:someone@elsewhere.example:site-admin":     Review,
		"sftp:live:uploader:write":                             Review,
	})
	if len(got) != 6 {
		t.Errorf("access flags %v", slices.Sorted(maps.Keys(got)))
	}
	// Without client_domains, the site's own domain is the client's: no file
	// needed for the common case.
	s := site0()
	s.Options = map[string]string{"home": "https://www.shop.example", "2:home": "https://brand.example"}
	own := Input{Facts: Facts{At: now, Site: s, Access: &AccessFacts{Kinsta: &KinstaAccess{Users: []KinstaUser{
		{Email: "editor@shop.example", Role: "site-admin", Scope: "site"},
		{Email: "pr@mail.brand.example", Role: "site-admin", Scope: "site"},
		{Email: "x@elsewhere.example", Role: "site-admin", Scope: "site"},
	}}}}, Policy: Policy{StaffDomains: []string{"staff.example"}, Skip: Skip{Accounts: true}}}
	if got := onlyKind(Check(own).Report, KindKinstaUser); len(got) != 1 || got["kinsta-user:x@elsewhere.example:site-admin"] == "" {
		t.Errorf("site-domain default: %v", got)
	}
	a.Kinsta = nil
	if r := Check(in).Report; !strings.Contains(noteTexts(r), "Kinsta users and SFTP accounts not checked") {
		t.Errorf("notes: %s", noteTexts(r))
	}
}

func TestExpectedOptionChanges(t *testing.T) {
	prev := &Baseline{Options: map[string]string{
		"home":          "http://site.example",
		"siteurl":       "http://site.example/wp",
		"2:home":        "https://sub.example",
		"3:home":        "http://old.example",
		"admin_email":   "a@staff.example",
		"2:admin_email": "a@staff.example",
		"3:admin_email": "a@staff.example",
	}}
	s := site0()
	s.Options = map[string]string{
		"home":          "https://site.example",           // same-host http->https: not flagged
		"siteurl":       "https://site.example/wp",        // same-host http->https: not flagged
		"2:home":        "http://sub.example",             // https->http downgrade: urgent
		"3:home":        "https://other.example",          // host changed: urgent
		"admin_email":   "dev+site@staff.example",         // staff->known staff (+tag): not flagged
		"2:admin_email": "unknown@staff.example",          // unknown staff addr: urgent
		"3:admin_email": "evil@attacker.example",          // external addr: urgent
	}
	r := Check(Input{
		Facts:  Facts{At: now, Site: s},
		Prev:   prev,
		Policy: Policy{StaffDomains: []string{"staff.example"}, StaffEmails: []string{"a@staff.example", "dev@staff.example"}},
	}).Report
	got := onlyKind(r, KindOption)
	want := map[string]Severity{
		"option:2:home:" + short("http://sub.example"):               Urgent,
		"option:3:home:" + short("https://other.example"):            Urgent,
		"option:2:admin_email:" + short("unknown@staff.example"):     Urgent,
		"option:3:admin_email:" + short("evil@attacker.example"):     Urgent,
	}
	if !maps.Equal(got, want) {
		t.Errorf("option flags = %v, want %v", got, want)
	}
}

func TestRepoDrivenPluginChanges(t *testing.T) {
	prev := &Baseline{
		Plugins:          map[string][]string{"1": {"kept/kept.php", "removed/removed.php", "toggled-off/toggled-off.php"}},
		InstalledPlugins: []string{"kept", "removed", "toggled-off", "already-there"},
	}
	s := site0()
	s.ActivePlugins = map[string][]string{"1": {"kept/kept.php", "newly-added/newly-added.php", "already-there/already-there.php"}}
	s.InstalledPlugins = []string{"kept", "newly-added", "toggled-off", "already-there"}
	repo := &Repo{Plugins: map[string]bool{"kept": true, "newly-added": true, "toggled-off": true, "already-there": true}}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev, Repo: repo}).Report
	got := onlyKind(r, KindPlugin)
	want := map[string]Severity{
		"plugin-activated:1:already-there": Review, // already installed, toggled on in admin
		"plugin-deactivated:1:toggled-off": Review, // still in repo & installed, toggled off in admin
		"plugin-inactive:toggled-off":      Review, // now inactive on all sites
	}
	if !maps.Equal(got, want) {
		t.Errorf("plugin flags = %v, want %v", got, want)
	}
}

func TestStructuralUserRolesDiff(t *testing.T) {
	s := site0()
	prev := &Baseline{
		Options:   s.Options,
		Sensitive: map[string]string{"user_roles": "oldhash"},
		Roles: map[string]map[string][]string{
			"1": {
				"administrator": {"manage_options", "read"},
				"editor":        {"edit_posts", "read"},
				"subscriber":    {"read"},
			},
		},
	}
	s.Sensitive = map[string]string{"user_roles": "newhash"} // skipped because s.Roles is set
	s.ActivePlugins = map[string][]string{"1": {"sitepress-multilingual-cms/sitepress.php"}}
	s.Roles = map[string]map[string][]string{
		"1": {
			"administrator": {"manage_options", "read", "wpml_manage_translation_management"}, // active plugin's own cap: not flagged
			"editor":        {"edit_posts", "manage_options", "read"},                         // core admin cap escalation: urgent
			"subscriber":    {"read", "wpml_manage_translation_management"},                   // public role gaining any cap: urgent
			"shadow_admin":  {"read", "manage_options"},                                       // unknown new role: urgent
		},
	}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report
	got := onlyKind(r, KindOption)
	want := map[string]Severity{
		"role-caps:1:editor:" + short("manage_options"):                           Urgent,
		"role-caps:1:subscriber:" + short("wpml_manage_translation_management"):   Urgent,
		"role-added:1:shadow_admin":                                               Urgent,
	}
	if !maps.Equal(got, want) {
		t.Errorf("role flags = %v, want %v", got, want)
	}
}
