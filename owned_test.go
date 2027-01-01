package audit

import (
	"strings"
	"testing"
)

const wpmlFile = "sitepress-multilingual-cms/sitepress.php"

// WPML's translator capabilities aren't injection while WPML is active; the
// rest of a user's extra capabilities still are, and so are WPML's names with
// WPML inactive.
func TestPluginOwnedCaps(t *testing.T) {
	s := site0()
	s.ActivePlugins = map[string][]string{"1": {wpmlFile}}
	s.Users = append(s.Users,
		User{ID: 20, Login: "tr", Roles: []string{"editor"}, ExtraCaps: []string{"translate", "manage_translations", "wpml_manage_languages"}},
		User{ID: 21, Login: "mixed", Roles: []string{"editor"}, ExtraCaps: []string{"translate", "manage_options"}})
	r := Check(Input{Facts: Facts{At: now, Site: s}}).Report
	caps := kind(r, KindCapabilities)
	if len(caps) != 1 || !strings.HasPrefix(caps[0].ID, "caps:21:") || strings.Contains(caps[0].Untrusted, "translate") {
		t.Fatalf("capability flags %+v", caps)
	}
	if !strings.Contains(noteTexts(r), "2 users hold capabilities that active plugins give") {
		t.Errorf("notes %s", noteTexts(r))
	}
	s.ActivePlugins = nil
	if n := len(kind(Check(Input{Facts: Facts{At: now, Site: s}}).Report, KindCapabilities)); n != 2 {
		t.Errorf("WPML inactive: %d capability flags, want 2", n)
	}
}

// A new hook with an active plugin's prefix is the plugin's own; the same
// hook without the plugin active is flagged.
func TestPluginOwnedCron(t *testing.T) {
	s := site0()
	s.ActivePlugins = map[string][]string{"1": {"wordpress-seo/wp-seo.php"}}
	s.Cron = map[string][]string{"1": {"wpseo_indexable_index_batch", "evil_hook"}}
	prev := &Baseline{Options: s.Options, Cron: map[string][]string{"1": {}}}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report
	got := ids(r)
	if got["cron:1:evil_hook"] != Review || got["cron:1:wpseo_indexable_index_batch"] != "" {
		t.Fatalf("cron flags %v", got)
	}
	if !strings.Contains(noteTexts(r), "1 new scheduled hooks belong to active plugins") {
		t.Errorf("notes %s", noteTexts(r))
	}
	s.ActivePlugins = nil
	if ids(Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report)["cron:1:wpseo_indexable_index_batch"] != Review {
		t.Error("a wpseo_ hook with Yoast inactive went unflagged")
	}
	s.ActivePlugins = map[string][]string{"1": {"pixelyoursite/facebook-pixel-master.php"}}
	s.Cron = map[string][]string{"1": {"pys_purchase_report_refresh"}}
	if got := ids(Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report); got["cron:1:pys_purchase_report_refresh"] != "" {
		t.Errorf("PixelYourSite's own hook flagged: %v", got)
	}
}

// A new hook a core function handles (a WordPress update scheduled it) is
// counted; one with the same kind of name and no core function is flagged.
func TestCoreCron(t *testing.T) {
	s := site0()
	s.Cron = map[string][]string{"1": {"wp_privacy_personal_data_cleanup_requests", "wp_evil_cleanup"}}
	s.CronCore = map[string][]string{"1": {"wp_privacy_personal_data_cleanup_requests"}}
	prev := &Baseline{Options: s.Options, Cron: map[string][]string{"1": {}}}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report
	got := ids(r)
	if got["cron:1:wp_evil_cleanup"] != Review || got["cron:1:wp_privacy_personal_data_cleanup_requests"] != "" {
		t.Fatalf("cron flags %v", got)
	}
	if !strings.Contains(noteTexts(r), "1 new scheduled hooks are handled by WordPress core functions") {
		t.Errorf("notes %s", noteTexts(r))
	}
}

// A new hook a host-managed plugin handles (such as Kinsta's auto-prepended
// /usr/share/kinsta_wp_plugins/patchstack/) is counted; one with the same
// prefix whose callback isn't in a host-managed path is still flagged.
func TestHostCron(t *testing.T) {
	s := site0()
	s.Cron = map[string][]string{"1": {"patchstack_send_ping", "patchstack_fake_hook"}}
	s.CronHost = map[string][]string{"1": {"patchstack_send_ping"}}
	prev := &Baseline{Options: s.Options, Cron: map[string][]string{"1": {}}}
	r := Check(Input{Facts: Facts{At: now, Site: s}, Prev: prev}).Report
	got := ids(r)
	if got["cron:1:patchstack_fake_hook"] != Review || got["cron:1:patchstack_send_ping"] != "" {
		t.Fatalf("cron flags %v", got)
	}
	if !strings.Contains(noteTexts(r), "1 new scheduled hooks are handled by host-managed plugins") {
		t.Errorf("notes %s", noteTexts(r))
	}
}

// WPML's Twig cache under uploads is counted while WPML is active, only in
// its exact shape; anything else there stays urgent.
func TestPluginOwnedUploadsPHP(t *testing.T) {
	hash := strings.Repeat("6a", 32)
	f := files("", map[string]string{
		"web/app/uploads/cache/wpml/twig/6a/" + hash + ".php": "aaaa",
		"web/app/uploads/cache/wpml/twig/00/" + hash + ".php": "bbbb", // folder isn't its name's start
		"web/app/uploads/cache/wpml/twig/6a/shell.php":        "cccc",
	})
	s := site0()
	s.ActivePlugins = map[string][]string{"1": {wpmlFile}}
	r := Check(Input{Facts: Facts{At: now, Site: s, Files: f}, Repo: &Repo{LocalWhy: "no install"}}).Report
	var flagged []string
	for _, fl := range kind(r, KindFile) {
		if strings.HasPrefix(fl.ID, "upload-php:") {
			flagged = append(flagged, fl.Untrusted)
		}
	}
	if len(flagged) != 2 || strings.Contains(strings.Join(flagged, " "), "/6a/"+hash) {
		t.Fatalf("upload-php flags %v", flagged)
	}
	if !strings.Contains(noteTexts(r), "1 PHP files under uploads are sitepress-multilingual-cms's compiled cache") {
		t.Errorf("notes %s", noteTexts(r))
	}
	s.ActivePlugins = nil
	n := 0
	for _, fl := range kind(Check(Input{Facts: Facts{At: now, Site: s, Files: f}, Repo: &Repo{LocalWhy: "no install"}}).Report, KindFile) {
		if strings.HasPrefix(fl.ID, "upload-php:") {
			n++
		}
	}
	if n != 3 {
		t.Errorf("WPML inactive: %d upload-php flags, want 3", n)
	}
}

// A document that is a media library attachment is a media library upload
// wherever it sits (a site without year/month folders keeps them in uploads'
// root): counted, or for review when its name suggests people's data; one
// that isn't stays urgent.
func TestExposedMediaAttachments(t *testing.T) {
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/Toimitussisältö-2018.pdf", Size: 1, Mtime: 1},
		{Path: "web/app/uploads/customers-2019.pdf", Size: 2, Mtime: 2},
		{Path: "web/app/uploads/sites/2/hinnasto.pdf", Size: 3, Mtime: 3},
		{Path: "web/app/uploads/stray.pdf", Size: 4, Mtime: 4},
	}}
	served := map[string]Answer{}
	for _, d := range f.Data {
		served[d.Path] = Answer{Status: 200, Type: "application/pdf"}
	}
	s := site0()
	s.MediaFiles = []string{"Toimitussisältö-2018.pdf", "customers-2019.pdf", "sites/2/hinnasto.pdf"}
	r := Check(Input{Facts: Facts{At: now, Site: s, Files: f, Web: &WebFacts{Base: "https://site.example", Files: served}}}).Report
	got := map[string]Severity{}
	for _, fl := range kind(r, KindExposed) {
		got[strings.SplitN(fl.Untrusted, " (", 2)[0]] = fl.Severity
	}
	if len(got) != 2 || got["web/app/uploads/stray.pdf"] != Urgent || got["web/app/uploads/customers-2019.pdf"] != Review {
		t.Fatalf("exposed flags %v", got)
	}
	if !strings.Contains(noteTexts(r), "2 documents in the media library not checked") {
		t.Errorf("notes %s", noteTexts(r))
	}
}

// A downloadable document a published page links to is counted; unlinked, or
// linked with a name that suggests people's data, it's still flagged.
func TestExposedLinkedDocuments(t *testing.T) {
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/brochure.pdf", Size: 1, Mtime: 1},
		{Path: "web/app/uploads/sites/2/price list.pdf", Size: 2, Mtime: 2},
		{Path: "web/app/uploads/stray.pdf", Size: 3, Mtime: 3},
		{Path: "web/app/uploads/customers-2019.pdf", Size: 4, Mtime: 4},
	}}
	served := map[string]Answer{}
	for _, d := range f.Data {
		served[d.Path] = Answer{Status: 200, Type: "application/pdf"}
	}
	s := site0()
	s.LinkedUploads = []string{"brochure.pdf", "sites/2/price list.pdf", "customers-2019.pdf"}
	r := Check(Input{Facts: Facts{At: now, Site: s, Files: f, Web: &WebFacts{Base: "https://site.example", Files: served}}}).Report
	got := map[string]bool{}
	for _, fl := range kind(r, KindExposed) {
		got[strings.SplitN(fl.Untrusted, " (", 2)[0]] = true
	}
	if !got["web/app/uploads/stray.pdf"] || !got["web/app/uploads/customers-2019.pdf"] || got["web/app/uploads/brochure.pdf"] || got["web/app/uploads/sites/2/price list.pdf"] {
		t.Fatalf("exposed flags %v", got)
	}
	if !strings.Contains(noteTexts(r), "2 downloadable documents under uploads that published pages link to") {
		t.Errorf("notes %s", noteTexts(r))
	}
}

// A companion plugin booted as a library by an active plugin (gds-mcp boots
// mcp-adapter) is counted rather than flagged inactive; once the active plugin
// is deactivated, the companion plugin is flagged inactive again.
func TestPluginOwnedLibraries(t *testing.T) {
	s := site0()
	s.InstalledPlugins = []string{"gds-mcp", "mcp-adapter", "unused"}
	s.ActivePlugins = map[string][]string{"1": {"gds-mcp/gds-mcp.php"}}
	r := Check(Input{Facts: Facts{At: now, Site: s}}).Report
	got := ids(r)
	if got["plugin-inactive:mcp-adapter"] != "" || got["plugin-inactive:unused"] != Review {
		t.Fatalf("plugin flags with gds-mcp active: %v", got)
	}
	if !strings.Contains(noteTexts(r), "1 inactive plugins booted as libraries by active plugins: not flagged") {
		t.Errorf("notes %s", noteTexts(r))
	}
	s.ActivePlugins = nil
	got = ids(Check(Input{Facts: Facts{At: now, Site: s}}).Report)
	if got["plugin-inactive:mcp-adapter"] != Review || got["plugin-inactive:gds-mcp"] != Review {
		t.Errorf("gds-mcp inactive: expected mcp-adapter and gds-mcp flagged, got %v", got)
	}
}
