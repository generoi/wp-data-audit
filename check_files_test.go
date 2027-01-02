package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func files(rev string, fs map[string]string) *FileFacts {
	return &FileFacts{Content: "web/app", Revision: rev, Files: fs, Silence: map[string]bool{}}
}

func TestUploadsAndUndeployed(t *testing.T) {
	f := files("", map[string]string{
		"web/app/uploads/2024/01/x.php":              "abcdef0123456789aaaa",
		"web/app/uploads/index.php":                  "e3b0c44298fc1c14",
		"web/app/plugins/akismet/akismet.php":        "1111",
		"web/app/plugins/evil/evil.php":              "2222",
		"web/app/mu-plugins/kinsta-mu-plugins.php":   "3333",
		"web/app/mu-plugins/kinsta-mu-plugins/x.php": "3334",
		"web/app/mu-plugins/ours.php":                "4444",
		"web/app/mu-plugins/dropped.php":             "5555",
		"web/app/object-cache.php":                   "6666",
	})
	f.Silence["web/app/uploads/index.php"] = true
	repo := &Repo{Plugins: map[string]bool{"akismet": true}, MuPlugins: map[string]bool{"ours.php": true}, Dropins: map[string]bool{}, LocalWhy: "no install",
		WPOrgPlugins: []string{"akismet", "patched"}}
	s := site0()
	s.Checksums = Checksums{
		Core: []string{"Warning: File doesn't verify against checksum: wp-includes/x.php", "Error: Couldn't get checksums from WordPress.org."},
		// wordpress-seo shares its slug with wordpress.org but is installed
		// from the vendor's own Composer package: not judged by those sums.
		Plugins: []PluginChecksum{{Plugin: "akismet", File: "a.php"}, {Plugin: "akismet", File: "composer.json", Message: "File is missing"},
			{Plugin: "patched", File: "b.php"}, {Plugin: "wordpress-seo", File: "composer.json"}}, PluginsSkipped: 2,
	}
	repo.PatchedPlugins = map[string]bool{"patched": true}
	r := Check(Input{Facts: Facts{At: now, Site: s, Files: f}, Repo: repo}).Report
	got := ids(r)
	for _, id := range []string{"upload-php:2024/01/x.php:abcdef0123456789", "plugin:evil", "mu-plugin:dropped.php", "dropin:object-cache.php", "plugin-checksum:akismet:a.php"} {
		if got[id] != Urgent {
			t.Errorf("%s: %q", id, got[id])
		}
	}
	if len(kind(r, KindChecksum)) != 2 { // one core file, one plugin file; the fetch error and the missing file are notes
		t.Errorf("checksum flags %v", kind(r, KindChecksum))
	}
	for id := range got {
		if strings.Contains(id, "patched") || strings.Contains(id, "kinsta") || strings.Contains(id, "wordpress-seo") || strings.HasPrefix(id, "upload-php:index.php") {
			t.Errorf("unexpected flag %s", id)
		}
	}
	if n := noteTexts(r); !strings.Contains(n, "Couldn't get checksums") || !strings.Contains(n, "2 plugin(s)") || !strings.Contains(n, "install from wordpress.org: wordpress-seo") || !strings.Contains(n, "aren't on the site (akismet/composer.json)") {
		t.Errorf("notes %s", n)
	}
	if !HasUploadsPHP(f) {
		t.Error("HasUploadsPHP missed 2024/01/x.php")
	}
	// A server that refuses PHP in uploads (403 for one that doesn't exist):
	// one review flag for every file there, none urgent.
	r = Check(Input{Facts: Facts{At: now, Site: s, Files: f, Web: &WebFacts{UploadsPHP: &Answer{Status: 403}}}, Repo: repo}).Report
	var php []Flag
	for _, fl := range r.Flags {
		if strings.HasPrefix(fl.ID, "upload-php:") {
			php = append(php, fl)
		}
	}
	if len(php) != 1 || php[0].Severity != Review || !strings.Contains(php[0].Untrusted, "2024/01/x.php") {
		t.Errorf("refused uploads PHP flags %+v", php)
	}
}

// Asset manifests the hasher judged by shape: pure ones aren't compared, even
// when the checkout built different ones; one with code is urgent, even with
// no build in the checkout.
func TestReleaseAssetShapes(t *testing.T) {
	local := map[string]string{"web/app/themes/theme/build/app.asset.php": "local-build"}
	server := map[string]string{
		"web/app/themes/theme/build/app.asset.php":    "deployed-build",
		"web/app/themes/theme/build/editor.asset.php": "0bad0bad0bad0bad0bad",
		"web/app/wflogs/config.php":                   "1",
		"web/app/wflogs/ips.php":                      "badc0debadc0debadc0de",
		"web/app/wflogs/rules.php":                    "3",
	}
	repo := &Repo{Plugins: map[string]bool{}, MuPlugins: map[string]bool{}, Dropins: map[string]bool{}, Revision: "abc123def", Local: local}
	f := files("abc123", server)
	f.Shapes = map[string]bool{"web/app/themes/theme/build/app.asset.php": true, "web/app/themes/theme/build/editor.asset.php": false,
		"web/app/wflogs/config.php": true, "web/app/wflogs/ips.php": false}
	r := Check(Input{Facts: Facts{At: now, Files: f}, Repo: repo}).Report
	var got []string
	for _, fl := range kind(r, KindRelease) {
		got = append(got, fl.ID)
	}
	slices.Sort(got)
	if strings.Join(got, " ") != "asset-shape:web/app/themes/theme/build/editor.asset.php:0bad0bad0bad0bad wflogs-shape:web/app/wflogs/ips.php:badc0debadc0deba" {
		t.Fatalf("release flags %v", got)
	}
	n := noteTexts(r)
	for _, want := range []string{"1 PHP file(s) not compared: built asset manifests", "1 PHP file(s) not compared: Wordfence firewall data files", "1 PHP file(s) not compared: Wordfence's compiled firewall rules"} {
		if !strings.Contains(n, want) {
			t.Errorf("notes lack %q:\n%s", want, n)
		}
	}
}

// Jetpack's firewall files aren't compared while Jetpack is active; another
// file in its folder still is, and so are its files once Jetpack is gone.
func TestReleaseJetpackWAF(t *testing.T) {
	server := map[string]string{
		"web/app/jetpack-waf/bootstrap.php":             "1",
		"web/app/jetpack-waf/rules/rules.php":           "2",
		"web/app/jetpack-waf/rules/allow-ip.php":        "3",
		"web/app/jetpack-waf/rules/block-ip.php":        "4",
		"web/app/jetpack-waf/rules/automatic-rules.php": "5",
		"web/app/jetpack-waf/shell.php":                 "6",
	}
	repo := &Repo{Plugins: map[string]bool{}, MuPlugins: map[string]bool{}, Dropins: map[string]bool{}, Revision: "abc123def", Local: map[string]string{}}
	check := func(site *SiteFacts) Report {
		return Check(Input{Facts: Facts{At: now, Files: files("abc123", server), Site: site}, Repo: repo}).Report
	}
	extras := func(r Report) string {
		var out []string
		for _, fl := range kind(r, KindRelease) {
			out = append(out, fl.Untrusted)
		}
		return strings.Join(out, " | ")
	}
	r := check(&SiteFacts{ActivePlugins: map[string][]string{"1": {"jetpack/jetpack.php"}}})
	if got := extras(r); !strings.Contains(got, "jetpack-waf/shell.php") || strings.Contains(got, "bootstrap.php") || strings.Contains(got, "rules/") {
		t.Errorf("with Jetpack active: %s", got)
	}
	if n := noteTexts(r); !strings.Contains(n, "5 PHP file(s) not compared: Jetpack's firewall files") {
		t.Errorf("notes:\n%s", n)
	}
	if got := extras(check(&SiteFacts{ActivePlugins: map[string][]string{"1": {}}})); !strings.Contains(got, "bootstrap.php") {
		t.Errorf("with Jetpack gone, its files should be flagged: %s", got)
	}
}

// The release's PHP files against a composer install of the deployed commit:
// one flag per package or theme, ignoring translations, unbuilt assets and
// the host's mu-plugin; nothing compared on a revision mismatch.
func TestReleaseComparedWithDeployedCommit(t *testing.T) {
	local := map[string]string{
		"vendor/acme/lib/src/A.php":           "aaaa",
		"web/wp/wp-includes/load.php":         "bbbb",
		"web/app/plugins/premium/premium.php": "cccc",
		"web/app/plugins/premium/inc/x.php":   "dddd",
		"web/app/themes/theme/functions.php":  "eeee",
		"web/app/languages/fi.l10n.php":       "ffff",
	}
	server := maps.Clone(local)
	server["web/app/plugins/premium/inc/x.php"] = "0bad"     // modified
	server["web/app/plugins/premium/inc/shell.php"] = "0ba2" // added
	server["web/app/themes/theme/build/index.asset.php"] = "9"
	server["web/app/themes/theme/dist/scripts/main.asset.php"] = "9b"
	server["web/app/languages/fi.l10n.php"] = "1234" // updated by WordPress
	server["web/app/mu-plugins/kinsta-mu-plugins/x.php"] = "5"
	repo := &Repo{Plugins: map[string]bool{"premium": true}, MuPlugins: map[string]bool{}, Dropins: map[string]bool{}, Revision: "abc123def", Local: local}
	check := func(f *FileFacts) Report { return Check(Input{Facts: Facts{At: now, Files: f}, Repo: repo}).Report }

	r := check(files("abc123", server))
	rel := kind(r, KindRelease)
	if len(rel) != 1 || !strings.HasPrefix(rel[0].ID, "release:web/app/plugins/premium:") || rel[0].Severity != Urgent ||
		!strings.Contains(rel[0].Message, "1 changed, 1 not in the release") || !strings.Contains(rel[0].Untrusted, "inc/shell.php") {
		t.Fatalf("release flags %+v", rel)
	}
	if n := noteTexts(r); !strings.Contains(n, "languages") || !strings.Contains(n, "build/") || strings.Contains(n, "could be forged") {
		t.Fatalf("notes %s", n)
	}
	// Changed core: the collector, which loads it, can't be trusted.
	core := maps.Clone(server)
	core["web/wp/wp-includes/load.php"] = "0bad9"
	if n := noteTexts(check(files("abc123", core))); !strings.Contains(n, "could be forged") {
		t.Fatalf("notes %s", n)
	}
	// Production on another commit: nothing compared, not even which plugins
	// the checkout deploys (production's commit may add one).
	other := maps.Clone(server)
	other["web/app/plugins/newer/newer.php"] = "7"
	r = check(files("fff999", other))
	if len(kind(r, KindRelease)) != 0 || ids(r)["plugin:newer"] != "" || !strings.Contains(noteTexts(r), "production runs fff999") {
		t.Fatalf("compared across commits: %v %s", r.Flags, noteTexts(r))
	}
}

// A git-sourced plugin whose checkout copy was edited by hand: production's
// file as composer.lock's ref has it isn't flagged (a note says so); one the
// ref doesn't have, or that GitHub can't serve, still is.
func TestReleaseEditedCheckoutComparedWithLockRef(t *testing.T) {
	sum := func(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
	atRef := map[string]string{"inc/a.php": "<?php // a", "inc/b.php": "<?php // b"}
	orig := fileAtRef
	t.Cleanup(func() { fileAtRef = orig })
	var asked []string
	fileAtRef = func(repo, ref, path string) ([]byte, error) {
		asked = append(asked, repo+"@"+ref+":"+path)
		if s, ok := atRef[path]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
	local := map[string]string{
		"web/app/plugins/fork/inc/a.php": sum("<?php // a, edited"),
		"web/app/plugins/fork/inc/b.php": sum("<?php // b, edited"),
	}
	server := map[string]string{
		"web/app/plugins/fork/inc/a.php": sum("<?php // a"),      // the ref's
		"web/app/plugins/fork/inc/b.php": sum("<?php // b, bad"), // neither
	}
	repo := &Repo{Plugins: map[string]bool{"fork": true}, MuPlugins: map[string]bool{}, Dropins: map[string]bool{}, Revision: "abc123def", Local: local,
		Sources: map[string]Source{"web/app/plugins/fork": {Repo: "acme/fork", Ref: "fc60653"}}}
	r := Check(Input{Facts: Facts{At: now, Files: files("abc123", server)}, Repo: repo}).Report
	rel := kind(r, KindRelease)
	if len(rel) != 1 || !strings.Contains(rel[0].Message, "1 changed, 0 not in the release") || !strings.Contains(rel[0].Untrusted, "inc/b.php") || strings.Contains(rel[0].Untrusted, "inc/a.php") {
		t.Fatalf("release flags %+v", rel)
	}
	if n := noteTexts(r); !strings.Contains(n, "web/app/plugins/fork: 1 PHP file(s) match composer.lock's ref") {
		t.Fatalf("notes %s", n)
	}
	if !slices.Contains(asked, "acme/fork@fc60653:inc/a.php") {
		t.Fatalf("asked %v", asked)
	}
}

// A wordpress.org mu-plugin whose checkout copy a formatter rewrote: the
// production file as composer.lock's zip has it isn't flagged.
func TestReleaseEditedCheckoutComparedWithWPOrgZip(t *testing.T) {
	sum := func(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
	orig := zipFiles
	t.Cleanup(func() { zipFiles = orig })
	zipFiles = func(u string) (map[string]string, error) {
		if u != "https://downloads.wordpress.org/plugin/env-bar.1.2.1.zip" {
			return nil, os.ErrNotExist
		}
		return map[string]string{"plugin.php": sum("<?php // upstream")}, nil
	}
	repo := &Repo{Plugins: map[string]bool{}, MuPlugins: map[string]bool{"env-bar": true}, Dropins: map[string]bool{}, Revision: "abc123def",
		Local:     map[string]string{"web/app/mu-plugins/env-bar/plugin.php": sum("<?php // reformatted")},
		WPOrgZips: map[string]string{"web/app/mu-plugins/env-bar": "https://downloads.wordpress.org/plugin/env-bar.1.2.1.zip"}}
	r := Check(Input{Facts: Facts{At: now, Files: files("abc123", map[string]string{"web/app/mu-plugins/env-bar/plugin.php": sum("<?php // upstream")})}, Repo: repo}).Report
	if rel := kind(r, KindRelease); len(rel) != 0 {
		t.Fatalf("release flags %+v", rel)
	}
	r = Check(Input{Facts: Facts{At: now, Files: files("abc123", map[string]string{"web/app/mu-plugins/env-bar/plugin.php": sum("<?php // tampered")})}, Repo: repo}).Report
	if rel := kind(r, KindRelease); len(rel) != 1 {
		t.Fatalf("tampered file not flagged: %+v", rel)
	}
}

func TestExposed(t *testing.T) {
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/wpallimport/files/asiakkaat_2019.csv", Size: 10, Mtime: 1551900000},
		{Path: "web/app/uploads/2024/05/brochure.pdf", Size: 1, Mtime: 1},          // media library
		{Path: "web/app/uploads/2024/05/customers-export.xlsx", Size: 2, Mtime: 2}, // ...but its name
		{Path: "web/app/uploads/gravity_forms/1-0123456789abcdef0123456789abcdef/2020/09/cv.pdf", Size: 3, Mtime: 1600000000},
		{Path: "web/app/uploads/gravity_forms/export/export-1700000000.csv", Size: 9, Mtime: 9},
		{Path: "web/app/uploads/gravity_forms/logs/gravityforms_0123abcd.txt", Size: 9, Mtime: 9},
		{Path: "web/app/uploads/sites/2/complianz/snapshots/policy.pdf"},
		{Path: "web/app/uploads/elementor/data.json"},
		{Path: "web/app/uploads/wc-logs/x.log", Size: 4, Mtime: 4},
		{Path: "web/backup.sql", Size: 5, Mtime: 5},
		{Path: "web/wp-config.php", Size: 6, Mtime: 6},
		{Path: "web/app/plugins/woocommerce/sample-data/x.csv", Size: 7, Mtime: 7}, // no install to compare
		{Path: "web/app/uploads/old.zip", Size: 8, Mtime: 8},
		{Path: "web/app/uploads/phpcs.xml", Size: 9, Mtime: 9}, // a copied repo's tooling
		{Path: "web/app/uploads/phpunit.xml.dist", Size: 9, Mtime: 9},
	}}
	cands, notes := Candidates(f, nil, nil)
	var paths []string
	for _, c := range cands {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, " ") != "web/backup.sql web/app/uploads/old.zip web/app/uploads/2024/05/customers-export.xlsx web/app/uploads/gravity_forms/export/export-1700000000.csv web/app/uploads/gravity_forms/logs/gravityforms_0123abcd.txt web/app/uploads/sites/2/complianz/snapshots/policy.pdf web/app/uploads/wpallimport/files/asiakkaat_2019.csv web/app/uploads/wc-logs/x.log" {
		t.Fatalf("candidates %v", paths)
	}
	// A document in uploads' own root is said to be there, not in a plugin's folder.
	for _, c := range cands {
		if want := map[string]string{"web/app/uploads/old.zip": "in the uploads folder itself, not the media library",
			"web/app/uploads/sites/2/complianz/snapshots/policy.pdf": "in a plugin's folder under uploads, not the media library"}[c.Path]; want != "" && c.Why != want {
			t.Errorf("%s: why %q, want %q", c.Path, c.Why, want)
		}
	}
	n := strings.Join(notes, "\n")
	for _, want := range []string{"1 documents in the media library", "1 Gravity Forms uploads", "oldest from 2020-09-13", "1 JSON files", "1 data files in plugins", "2 code-checker configs"} {
		if !strings.Contains(n, want) {
			t.Errorf("notes lack %q:\n%s", want, n)
		}
	}
	w := &WebFacts{Base: "https://site.example", Files: map[string]Answer{
		"web/backup.sql":                                               {Status: 200, Type: "application/sql"},
		"web/app/uploads/old.zip":                                      {Status: 301},
		"web/app/uploads/2024/05/customers-export.xlsx":                {Status: 200, Type: "text/csv"},
		"web/app/uploads/wpallimport/files/asiakkaat_2019.csv":         {Status: 200, Type: "text/csv"},
		"web/app/uploads/wc-logs/x.log":                                {Status: 403},
		"web/app/uploads/sites/2/complianz/snapshots/policy.pdf":       {Status: 404},
		"web/app/uploads/gravity_forms/export/export-1700000000.csv":   {Status: 200, Type: "text/csv"},
		"web/app/uploads/gravity_forms/logs/gravityforms_0123abcd.txt": {Status: 403},
	}, Listings: map[string]Listing{"web/app/uploads/wpallimport/files": {Listed: true}}}
	r := Check(Input{Facts: Facts{At: now, Files: f, Web: w}}).Report
	got := map[string]Severity{}
	for _, f := range kind(r, KindExposed) {
		got[strings.SplitN(f.Untrusted, " ", 2)[0]] = f.Severity
	}
	for p, want := range map[string]Severity{
		"web/backup.sql":                                Urgent,
		"web/app/uploads/wpallimport/files:":            Urgent, // one flag for the plugin folder
		"web/app/uploads/2024/05/customers-export.xlsx": Review, // media library: public on purpose
		"web/app/uploads/old.zip":                       Review, // a redirect isn't the file
		"web/app/uploads/wpallimport/files":             Urgent, // listed
		"web/app/uploads/gravity_forms/export:":         Urgent, // an entry export left behind
	} {
		if got[p] != want {
			t.Errorf("%s: %q, want %s (all %v)", p, got[p], want, got)
		}
	}
	if len(got) != 6 || !strings.Contains(noteTexts(r), "1 logs on the server") {
		t.Errorf("flags %v, notes %s", got, noteTexts(r))
	}
}

// A plugin's own uploads files are only counted while the plugin is active on
// that file's site; left behind, they're flagged, and so is a name suggesting
// people's data next to them. A folder the repo declares public is only counted.
func TestExposedOwnedFolders(t *testing.T) {
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/wpallexport/exports/0123456789abcdef0123456789abcdef/product-feed.csv", Size: 1, Mtime: 1},
		{Path: "web/app/uploads/wpallexport/exports/0123456789abcdef0123456789abcdef/orders-export.csv", Size: 8, Mtime: 8},
		{Path: "web/app/uploads/wpallimport/files/hubspot.csv", Size: 2, Mtime: 2},
		{Path: "web/app/uploads/sites/2/wpallexport/exports/b2/x.csv", Size: 3, Mtime: 3},
		{Path: "web/app/uploads/models/mc6-t-3d/index.html", Size: 4, Mtime: 4},
		{Path: "web/app/uploads/models/mc6-t-3d-old/index.html", Size: 5, Mtime: 5},
		{Path: "web/app/uploads/sites/2/complianz/snapshots/policy.pdf", Size: 6, Mtime: 6}, // network-active
		{Path: "web/app/uploads/price-list.pdf", Size: 7, Mtime: 7},                         // declared, in uploads' root
	}}
	served := map[string]Answer{}
	for _, d := range f.Data {
		served[d.Path] = Answer{Status: 200, Type: "text/csv"}
	}
	site := &SiteFacts{ActivePlugins: map[string][]string{
		"1": {"wp-all-export-pro/wp-all-export-pro.php"}, "2": {"akismet/akismet.php"}, // installed or not, wp-all-import isn't active
		"network": {"complianz-gdpr-premium/complianz-gpdr-premium.php"},
	}}
	repo := &Repo{PublicUploads: []string{"/models/mc6-t-3d/", "price-list.pdf"}}
	r := Check(Input{Facts: Facts{At: now, Site: site, Files: f, Web: &WebFacts{Base: "https://site.example", Files: served}}, Repo: repo}).Report
	var flagged []string
	for _, fl := range kind(r, KindExposed) {
		flagged = append(flagged, strings.SplitN(fl.Untrusted, ":", 2)[0])
	}
	slices.Sort(flagged)
	want := []string{"web/app/uploads/models/mc6-t-3d-old", "web/app/uploads/sites/2/wpallexport/exports", "web/app/uploads/wpallexport/exports", "web/app/uploads/wpallimport/files"}
	if !slices.Equal(flagged, want) {
		t.Errorf("flagged %v, want %v", flagged, want)
	}
	n := noteTexts(r)
	for _, w := range []string{"1 files in wp-all-export-pro's own uploads folder", "1 files in complianz-gdpr-premium's own uploads folder", "2 files under uploads the repo's data-audit.json declares public"} {
		if !strings.Contains(n, w) {
			t.Errorf("notes lack %q:\n%s", w, n)
		}
	}
	// Without the collector there's no telling what's active: flagged.
	r = Check(Input{Facts: Facts{At: now, Files: f, Web: &WebFacts{Base: "https://site.example", Files: served}}, Repo: repo}).Report
	if len(kind(r, KindExposed)) != 5 {
		t.Errorf("without site facts: %v", kind(r, KindExposed))
	}
}

// Feed and sitemap plugins own only the exact files they serve; anything else
// in their folders is judged as usual. Gravity Forms' logs are one review flag
// per folder, served or not, while one without GF's random token is urgent.
func TestExposedPluginPathsAndGFLogs(t *testing.T) {
	tok := "0123456789abcdef0123456789abcdef01234567"
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/woo-feed/google/xml/google-shopping-feed.xml", Size: 1, Mtime: 1},
		{Path: "web/app/uploads/woo-feed/logs-abc/google-shopping-feed.csv", Size: 2, Mtime: 2},
		{Path: "web/app/uploads/sites/2/rank-math/rank_math_0123456789abcdef0123456789abcdef.xml", Size: 3, Mtime: 3},
		{Path: "web/app/uploads/sites/2/rank-math/export.csv", Size: 4, Mtime: 4},
		{Path: "web/app/uploads/gravity_forms/logs/gravityforms_" + tok + ".txt", Size: 2048, Mtime: 5},
		{Path: "web/app/uploads/gravity_forms/logs/gravityformsmailchimp_" + tok + "_20261116101905.txt", Size: 1024, Mtime: 6},
		{Path: "web/app/uploads/sites/2/gravity_forms/logs/gravityforms_" + tok + "_2026122640713.txt", Size: 512, Mtime: 6},
		{Path: "web/app/uploads/sites/3/gravity_forms/logs/gravityforms_" + tok + ".txt", Size: 10, Mtime: 7},
		{Path: "web/app/uploads/sites/4/gravity_forms/logs/debug.txt", Size: 11, Mtime: 8},
	}}
	web := map[string]Answer{}
	for _, d := range f.Data {
		web[d.Path] = Answer{Status: 200, Type: "text/plain"}
	}
	web["web/app/uploads/sites/3/gravity_forms/logs/gravityforms_"+tok+".txt"] = Answer{Status: 403}
	site := &SiteFacts{ActivePlugins: map[string][]string{
		"network": {"webappick-product-feed-for-woocommerce/woo-feed.php", "seo-by-rank-math/rank-math.php"},
	}}
	r := Check(Input{Facts: Facts{At: now, Site: site, Files: f, Web: &WebFacts{Base: "https://site.example", Files: web}}, Repo: &Repo{}}).Report
	got := map[string]Severity{}
	for _, fl := range kind(r, KindExposed) {
		got[strings.SplitN(fl.Untrusted, ":", 2)[0]] = fl.Severity
	}
	want := map[string]Severity{
		"web/app/uploads/woo-feed/logs-abc":          Urgent, // a copy outside the feed paths
		"web/app/uploads/sites/2/rank-math":          Urgent, // export.csv isn't a sitemap cache
		"web/app/uploads/gravity_forms/logs":         Review,
		"web/app/uploads/sites/2/gravity_forms/logs": Review, // 13-digit unpadded-hour rotation timestamp
		"web/app/uploads/sites/3/gravity_forms/logs": Review, // not served: still logging
		"web/app/uploads/sites/4/gravity_forms/logs": Urgent, // no token: guessable
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s: %q, want %q (all: %v)", k, got[k], sev, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("flags %v, want %v", got, want)
	}
	if n := noteTexts(r); !strings.Contains(n, "1 files in webappick-product-feed-for-woocommerce's own") || !strings.Contains(n, "1 files in seo-by-rank-math's own") {
		t.Errorf("notes %s", n)
	}
	// A log in use grows and rotates: the folder's flag keeps its id, so an
	// accept holds.
	ids := func(r Report) map[string]bool {
		out := map[string]bool{}
		for _, fl := range kind(r, KindExposed) {
			if strings.HasPrefix(fl.ID, "gf-logs:") {
				out[fl.ID] = true
			}
		}
		return out
	}
	before := ids(r)
	f.Data[4].Size, f.Data[4].Mtime = 4096, 50
	f.Data = append(f.Data, DataFile{Path: "web/app/uploads/gravity_forms/logs/gravityforms_" + tok + "_20261201000000.txt", Size: 5, Mtime: 51})
	web[f.Data[len(f.Data)-1].Path] = Answer{Status: 200, Type: "text/plain"}
	after := ids(Check(Input{Facts: Facts{At: now, Site: site, Files: f, Web: &WebFacts{Base: "https://site.example", Files: web}}, Repo: &Repo{}}).Report)
	if len(before) != 3 || !maps.Equal(before, after) {
		t.Errorf("gf-logs ids changed as the logs grew: %v -> %v", before, after)
	}
}

// WP All Import's downloaded feed copies are one review flag per site while
// the plugin is active, keyed so the next run's new file and folder don't
// change it; an uploaded import file next to them is still urgent, and so
// are feed copies once the plugin is gone.
func TestExposedWPAllImportFeedCopies(t *testing.T) {
	hash := func(c byte) string { return strings.Repeat(string(c), 32) }
	f := &FileFacts{Content: "web/app", Data: []DataFile{
		{Path: "web/app/uploads/wpallimport/uploads/" + hash('a') + "/1794916968.xml", Size: 1, Mtime: 1},
		{Path: "web/app/uploads/wpallimport/uploads/" + hash('b') + "/1786540307.tmp.csv", Size: 2, Mtime: 2},
		{Path: "web/app/uploads/wpallimport/files/contacts-import.csv", Size: 3, Mtime: 3},
		{Path: "web/app/uploads/sites/2/wpallimport/uploads/" + hash('c') + "/1794916968.xml", Size: 4, Mtime: 4},
	}}
	web := map[string]Answer{}
	for _, d := range f.Data {
		web[d.Path] = Answer{Status: 200, Type: "text/xml"}
	}
	site := &SiteFacts{ActivePlugins: map[string][]string{"1": {"wp-all-import-pro/wp-all-import-pro.php"}}}
	check := func() Report {
		return Check(Input{Facts: Facts{At: now, Site: site, Files: f, Web: &WebFacts{Base: "https://site.example", Files: web}}, Repo: &Repo{}}).Report
	}
	flags := func(r Report) map[string]Severity {
		out := map[string]Severity{}
		for _, fl := range kind(r, KindExposed) {
			out[fl.ID] = fl.Severity
		}
		return out
	}
	got := flags(check())
	feeds := "wpai-feeds:" + idPart("web/app/uploads/wpallimport/uploads")
	if got[feeds] != Review {
		t.Errorf("main site's feed copies: %q, want review (all: %v)", got[feeds], got)
	}
	urgent := 0
	for id, sev := range got {
		if id != feeds && sev == Urgent {
			urgent++
		}
	}
	// contacts-import.csv (uploaded, own name) and site 2's copies (the
	// plugin isn't active there).
	if urgent != 2 || len(got) != 3 {
		t.Errorf("flags %v, want the feed review flag and 2 urgent", got)
	}
	// The next run writes a new file in a new folder: the id holds.
	f.Data = append(f.Data, DataFile{Path: "web/app/uploads/wpallimport/uploads/" + hash('d') + "/1797000000.xml", Size: 5, Mtime: 5})
	web[f.Data[len(f.Data)-1].Path] = Answer{Status: 200, Type: "text/xml"}
	if after := flags(check()); after[feeds] != Review || len(after) != 3 {
		t.Errorf("after the next run: %v", after)
	}
}

func TestPersonalNames(t *testing.T) {
	for name, want := range map[string]bool{
		"asiakkaat_02_2019.csv": true, "members-2024.xlsx": true, "quotes-export-2025.zip": true,
		"jäsenrekisteri.xls": true, "orders.csv": true, "cv_jane.pdf": true, "users.json": true,
		"X100-User-Manual.pdf": false, "kaspar-hauser-story.pdf": false, "order-form.pdf": false,
		"application-note.pdf": false, "client-manager-job-description.pdf": false,
	} {
		if personal(name) != want {
			t.Errorf("personal(%q) = %v", name, !want)
		}
	}
}

// The hasher's output: sha256sum lines per section, an escaped odd name, a
// name that tries to forge a line, and DATA lines.
func TestParseFiles(t *testing.T) {
	h := strings.Repeat("a", 64)
	out := "motd noise\n\nWPDA-BEGIN\nVERSION 1\nCONTENT web/app\nFILES\n" +
		h + "  web/app/plugins/p/p.php\n" +
		`\` + h + `  web/app/uploads/x\nSILENCE\n` + h + `  web/app/uploads/shell.php` + "\n" + // one file, newline in its name
		h + "  web/app/uploads//y.php\n" +
		"SILENCE\n" + h + "  web/app/uploads/index.php\n" +
		"DATA\nDATA 123 1551900000.12345 web/app/uploads//a b.csv\nWPDA-END\n"
	f, err := ParseFiles([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if f.Content != "web/app" || len(f.Files) != 3 || f.Files["web/app/uploads/y.php"] != h || !f.Silence["web/app/uploads/index.php"] {
		t.Fatalf("files %+v", f)
	}
	if f.Silence["web/app/uploads/shell.php"] || f.Files["web/app/uploads/x\nSILENCE\n"+h+"  web/app/uploads/shell.php"] != h {
		t.Fatalf("a file name forged a line: %+v", f)
	}
	if len(f.Data) != 1 || f.Data[0] != (DataFile{Path: "web/app/uploads/a b.csv", Size: 123, Mtime: 1551900000}) {
		t.Fatalf("data %+v", f.Data)
	}
	if _, err := ParseFiles([]byte("\nWPDA-BEGIN\nVERSION 1\nFILES\n")); err == nil {
		t.Fatal("parsed output that was cut short")
	}
}

// The current hasher's one uploads walk: guards as SILENT lines, empty PHP
// files known by their hash (only under uploads), lines in any order.
func TestParseFilesOneWalk(t *testing.T) {
	h := strings.Repeat("a", 64)
	out := "\nWPDA-BEGIN\nVERSION 1\nCONTENT web/app\nFILES\n" +
		emptySHA + "  web/app/plugins/p/empty.php\n" +
		"DATA 5 1551900000 web/app/uploads/a.sql\n" +
		"SILENT web/app/uploads//guard.php\n" +
		h + "  web/app/uploads/guard.php\n" +
		emptySHA + "  web/app/uploads/2020/index.php\n" +
		"TIME uploads 2.5\nWPDA-END\n"
	f, err := ReadFiles(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Silence["web/app/uploads/guard.php"] || !f.Silence["web/app/uploads/2020/index.php"] || f.Silence["web/app/plugins/p/empty.php"] {
		t.Fatalf("silence %v", f.Silence)
	}
	if len(f.Files) != 3 || len(f.Data) != 1 {
		t.Fatalf("files %v data %v", f.Files, f.Data)
	}
	if _, err := ReadFiles(strings.NewReader("\nWPDA-BEGIN\n" + strings.Repeat("x", maxLine+1) + "\nWPDA-END\n")); err == nil {
		t.Fatal("read a line over maxLine")
	}
}

func TestScriptAndParseSite(t *testing.T) {
	s, err := Script(map[string][]string{"members.example": {"subscriber"}, "3": {"member"}}, SectionContent, SectionChecksums)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "<?php\n$wpda_skip = ['content' => true, 'checksums' => true, ];\n$wpda_public_roles = ['3' => ['member', ], 'members.example' => ['subscriber', ], ];\n") {
		t.Fatalf("script head: %.160s", s)
	}
	for _, bad := range []func() error{
		func() error { _, err := Script(nil, "x'];system('id');//"); return err },
		func() error { _, err := Script(map[string][]string{"x": {"x'];system('id');//"}}); return err },
		func() error { _, err := Script(map[string][]string{"x'] + [": {"a"}}); return err },
	} {
		if bad() == nil {
			t.Error("unsafe input went into the script")
		}
	}
	if php, err := exec.LookPath("php"); err == nil {
		p := filepath.Join(t.TempDir(), "c.php")
		os.WriteFile(p, []byte(s), 0o644)
		if out, err := exec.Command(php, "-l", p).CombinedOutput(); err != nil {
			t.Fatalf("php -l: %s", out)
		}
	}
	site, err := ParseSite([]byte("Notice: noise\n\nWPDA-BEGIN\n{\"version\":1,\"role_counts\":{\"customer\":3}}\nWPDA-END\n"))
	if err != nil || site.RoleCounts["customer"] != 3 {
		t.Fatalf("parse: %v %+v", err, site)
	}
	if _, err := ParseSite([]byte("\nWPDA-BEGIN\n{\"version\":1")); err == nil {
		t.Fatal("parsed output that was cut short")
	}
}

// The collector's content scan, run on its own: a plain script or iframe
// with an entity in it is one plain hit, not an encoded one as well; an
// entity-encoded script is caught as escaped, a base64 one as base64.
func TestContentScanEncoded(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no php")
	}
	_, scan, ok := strings.Cut(collector, "$wpda_self = '';")
	scan, _, ok2 := strings.Cut(scan, "// One entry per distinct kind + value")
	if !ok || !ok2 {
		t.Fatal("the content scan isn't where the test looks for it in collector.php")
	}
	cases := map[string]struct{ text, want string }{
		"escape helper":   {`<p>x</p><script>function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}</script>`, "script-inline"},
		"map attribution": {`<script>L.tileLayer(u,{attribution:'&copy; OpenStreetMap'})</script>`, "script-inline"},
		"iframe query":    {`<iframe src="https://www.youtube.com/embed/x?a=1&amp;b=2"></iframe>`, "iframe"},
		"encoded":         {`<p>&lt;script src="https://evil.example/x.js"&gt;&lt;/script&gt;</p>`, "escaped script-src"},
		"base64":          {`<p>PHNjcmlwdCBzcmM9Imh0dHBzOi8vZXZpbC5leGFtcGxlL3guanMiPjwvc2NyaXB0Pg==</p>`, "base64 script-src"},
		"plain and encoded": {`<script>a='&amp;'</script><p>&lt;script src="https://evil.example/x.js"&gt;&lt;/script&gt;</p>`,
			"escaped script-src script-inline"},
		// An unclosed script runs to the end: what's encoded after it is rescanned.
		"unclosed": {`<script>a='&amp;'; &lt;iframe src="https://evil.example/"&gt;`, "escaped iframe escaped script-inline script-inline"},
	}
	in := map[string]string{}
	for name, c := range cases {
		in[name] = c.text
	}
	b, _ := json.Marshal(in)
	p := filepath.Join(t.TempDir(), "scan.php")
	driver := "<?php\n$wpda_self = 'site.example';" + scan + `
$out = [];
foreach (json_decode(stream_get_contents(STDIN), true) as $name => $text) {
    $hits = array_map(fn ($f) => ($f[2] !== '' ? $f[2] . ' ' : '') . $f[0], array_values($wpda_scan($text, '')));
    sort($hits);
    $out[$name] = implode(' ', $hits);
}
echo json_encode($out);
`
	if err := os.WriteFile(p, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(php, p)
	cmd.Stdin = bytes.NewReader(b)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("php: %v %s", err, out)
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for name, c := range cases {
		if got[name] != c.want {
			t.Errorf("%s: %q, want %q", name, got[name], c.want)
		}
	}
}

func TestReadRepo(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("composer.json", `{"extra":{"installer-paths":{
		"web/app/mu-plugins/{$name}/":["type:wordpress-muplugin","wp-plugin/moved"],
		"web/app/plugins/custom-dir/":["vendor/literal-dir"],
		"web/app/plugins/{$name}/":["type:wordpress-plugin"]},
		"dropin-paths":{"web/app/":["package:wp-plugin/cache:wp-cache-phase1.php"],"web/app/mu-plugins":["package:vendor/cli:plugin/login-server.php"]},
		"patches":{"wp-plugin/fixed":{},"roots/wordpress-no-content":{},"acme/patched-fork":{}}}}`)
	write("data-audit.json", `{"public_roles":{"members.example":["subscriber"]},"client_domains":["client.example"],"inactive_plugins":["library"],"client_manages_network_sites":true}`)
	write("composer.lock", `{"packages":[
		{"name":"wp-plugin/fixed","type":"wordpress-plugin"},
		{"name":"wp-plugin/zipped","type":"wordpress-plugin","dist":{"type":"zip","url":"https://downloads.wordpress.org/plugin/zipped.1.0.zip"}},
		{"name":"wp-plugin/moved","type":"wordpress-plugin"},
		{"name":"vendor/mu","type":"wordpress-muplugin"},
		{"name":"vendor/renamed-package","type":"wordpress-plugin","extra":{"installer-name":"renamed"}},
		{"name":"vendor/literal-dir","type":"wordpress-plugin"},
		{"name":"vendor/lib","type":"library","source":{"type":"git","url":"https://github.com/vendor/lib.git","reference":"1111"}},
		{"name":"acme/fork","type":"wordpress-plugin","source":{"type":"git","url":"git@github.com:acme/fork.git","reference":"fc60653"}},
		{"name":"acme/patched-fork","type":"wordpress-plugin","source":{"type":"git","url":"https://github.com/acme/patched-fork","reference":"2222"}},
		{"name":"acme/zip","type":"wordpress-plugin","source":{"type":"zip","url":"https://example.com/zip.zip","reference":"3333"}},
		{"name":"acme/dist","type":"wordpress-plugin","dist":{"type":"zip","url":"https://api.github.com/repos/acme/dist/zipball/4444","reference":"4444"}},
		{"name":"acme/released","type":"wordpress-plugin","source":{"type":"git","url":"https://github.com/acme/released.git","reference":"5555"},"dist":{"type":"zip","url":"https://github.com/acme/released/releases/download/v1.2.0/released.zip","reference":"5555"}}],
		"packages-dev":[{"name":"wp-plugin/dev-only","type":"wordpress-plugin"}]}`)
	write("web/app/mu-plugins/local.php", "<?php")
	write("web/app/plugins/custom/custom.php", "<?php")
	write("web/app/plugins/woocommerce/sample-data/x.csv", "a,b")
	write("web/app/object-cache.php", "<?php")
	write("vendor/composer/installed.json", "{}")
	write("vendor/composer/autoload_static.php", "<?php")
	write("vendor/acme/lib/A.php", "<?php // a")
	write("web/app/uploads/2024/x.php", "<?php")
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	repo, err := ReadRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if repo.Local != nil || repo.Dir == "" || !repo.Comparable("") {
		t.Fatalf("before hashing: local %d files, dir %q", len(repo.Local), repo.Dir)
	}
	repo.HashInstall()
	check := func(name string, set map[string]bool, want ...string) {
		t.Helper()
		if len(set) != len(want) {
			t.Errorf("%s: %v, want %v", name, set, want)
		}
		for _, w := range want {
			if !set[w] {
				t.Errorf("%s: missing %s in %v", name, w, set)
			}
		}
	}
	check("plugins", repo.Plugins, "fixed", "zipped", "custom", "renamed", "custom-dir", "woocommerce", "fork", "patched-fork", "zip", "dist", "released")
	if want := map[string]string{"web/app/plugins/zipped": "https://downloads.wordpress.org/plugin/zipped.1.0.zip"}; !maps.Equal(repo.WPOrgZips, want) {
		t.Errorf("wordpress.org zips %v, want %v", repo.WPOrgZips, want)
	}
	if len(repo.Sources) != 2 || repo.Sources["web/app/plugins/fork"] != (Source{Repo: "acme/fork", Ref: "fc60653"}) || repo.Sources["web/app/plugins/released"] != (Source{Repo: "acme/released", Ref: "5555"}) {
		t.Errorf("sources %v: only the unpatched plugins from GitHub", repo.Sources)
	}
	// Every plugin package but wordpress.org's, from GitHub's dist archive or
	// release asset, or its git source.
	if want := map[string]Package{
		"renamed":      {Name: "vendor/renamed-package"},
		"custom-dir":   {Name: "vendor/literal-dir"},
		"fork":         {Name: "acme/fork", Repo: "acme/fork", Ref: "fc60653"},
		"patched-fork": {Name: "acme/patched-fork", Repo: "acme/patched-fork", Ref: "2222", Patched: true},
		"zip":          {Name: "acme/zip"},
		"dist":         {Name: "acme/dist", Repo: "acme/dist", Ref: "4444"},
		"released":     {Name: "acme/released", Repo: "acme/released", Ref: "5555", Release: "v1.2.0/released.zip"},
	}; !maps.Equal(repo.Packages, want) {
		t.Errorf("packages %v, want %v", repo.Packages, want)
	}
	check("mu-plugins", repo.MuPlugins, "moved", "mu", "local.php", "login-server.php")
	check("dropins", repo.Dropins, "object-cache.php", "wp-cache-phase1.php")
	check("patched", repo.PatchedPlugins, "fixed", "patched-fork")
	if !repo.PatchedCore {
		t.Error("core patch not seen")
	}
	if got := repo.PublicRoles["members.example"]; len(got) != 1 || got[0] != "subscriber" || len(repo.ClientDomains) != 1 || !slices.Equal(repo.InactivePlugins, []string{"library"}) || !repo.ClientManagesNetworkSites {
		t.Errorf("data-audit settings: %v %v %v %v", repo.PublicRoles, repo.ClientDomains, repo.InactivePlugins, repo.ClientManagesNetworkSites)
	}
	sum := sha256.Sum256([]byte("<?php // a")) // hashed like hasher.sh's sha256sum
	if got := repo.Local["vendor/acme/lib/A.php"]; got != hex.EncodeToString(sum[:]) {
		t.Errorf("local hash %q", got)
	}
	for p := range repo.Local {
		if strings.HasPrefix(p, "vendor/composer/") || strings.Contains(p, "/uploads/") {
			t.Errorf("hashed %s", p)
		}
	}
	if len(repo.Revision) != 40 || !repo.Comparable(repo.Revision[:12]) || !repo.Has("web/app/plugins/woocommerce/sample-data/x.csv") || repo.Has("web/app/nope.csv") {
		t.Errorf("revision %q, comparable/has wrong", repo.Revision)
	}
}

// A checkout at another commit than production: what production's commit
// tracks is the release's own (not what the working tree has), Composer's
// folders are only counted, and anything else is a candidate.
func TestCandidatesAtDeployedCommit(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	os.MkdirAll(filepath.Join(dir, "web/app/acf-json"), 0o755)
	os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":[]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "web/app/acf-json/group_1.json"), []byte(`{}`), 0o644)
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "deployed")
	deployed := git("rev-parse", "HEAD")
	git("rm", "-q", "web/app/acf-json/group_1.json") // the checkout moved on: the file is gone from it
	git("commit", "-q", "-m", "later")

	repo, err := ReadRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &FileFacts{Content: "web/app", Revision: deployed[:12], Data: []DataFile{
		{Path: "web/app/acf-json/group_1.json"},
		{Path: "web/app/plugins/p/sample.csv"},
		{Path: "web/app/export.csv"},
	}}
	cands := func() (paths []string) {
		c, _ := Candidates(f, repo, nil)
		for _, x := range c {
			paths = append(paths, x.Path)
		}
		return paths
	}
	if got := cands(); !slices.Contains(got, "web/app/acf-json/group_1.json") {
		t.Fatalf("without git's list a stale checkout can't vouch for a file: %v", got)
	}
	repo.LoadTracked(deployed[:12])
	if got := cands(); len(got) != 1 || got[0] != "web/app/export.csv" {
		t.Fatalf("candidates %v, want only the untracked export", got)
	}
	// A commit git doesn't have and with no GitHub remote: nothing loaded
	// (the temp repo has no origin, so gh can't resolve it either).
	repo.LoadTracked("0123456789ab")
	if repo.TrackedAt == "0123456789ab" {
		t.Fatal("loaded a commit git doesn't have")
	}
}

// A checkout at production's commit with no composer install (a worktree
// whose Composer files differ from the main checkout's): what its commit
// tracks is the release's own, with or without a known deployed commit.
func TestCandidatesNoInstall(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	os.MkdirAll(filepath.Join(dir, "web/app/acf-json"), 0o755)
	os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":[]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "web/app/acf-json/group_1.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(dir, "web/v2.json"), []byte(`{}`), 0o644)
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "deployed")
	deployed := git("rev-parse", "HEAD")

	repo, err := ReadRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if repo.Dir != "" {
		t.Fatal("the checkout has no install")
	}
	for _, rev := range []string{deployed[:12], ""} {
		f := &FileFacts{Content: "web/app", Revision: rev, Data: []DataFile{
			{Path: "web/app/acf-json/group_1.json"},
			{Path: "web/v2.json"},
			{Path: "web/app/export.csv"},
		}}
		c, _ := Candidates(f, repo, nil)
		if len(c) != 1 || c[0].Path != "web/app/export.csv" {
			t.Errorf("deployed %q: candidates %v, want only the untracked export", rev, c)
		}
	}
}
