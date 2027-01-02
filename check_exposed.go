package audit

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// MaxCandidates caps the files whose public URL is asked about.
const MaxCandidates = 300

// Candidate is a file a web server may hand out that shouldn't be public.
type Candidate struct {
	DataFile
	Type  string // dump, secret, repo, backup, archive, log, document
	Why   string
	Media bool // a media library upload: public on purpose, only its name is odd
}

var (
	typeRE = []struct {
		typ string
		re  *regexp.Regexp
	}{
		{"repo", regexp.MustCompile(`(^|/)\.git/config$`)},
		{"dump", regexp.MustCompile(`(?i)\.(sql(\..+)?|dump|sqlite3?|db|mdb|wpress)$`)},
		{"secret", regexp.MustCompile(`(?i)((^|/)\.env(\..*)?|\.env|\.key|\.pem|\.p12|\.pfx)$`)},
		{"log", regexp.MustCompile(`(?i)\.log$`)},
		{"archive", regexp.MustCompile(`(?i)\.(zip|tar(\..+)?|tgz|7z|rar)$`)},
		{"backup", regexp.MustCompile(`(?i)(\.(bak|backup|old|orig|save|swp)|~|(^|/)wp-config[^/]*)$`)},
	}
	typeRank = map[string]int{"dump": 0, "secret": 1, "repo": 2, "backup": 3, "archive": 4, "document": 5, "log": 6}

	mediaRE = regexp.MustCompile(`^(sites/\d+/)?\d{4}/\d{2}/`)
	// Gravity Forms' entry uploads: gravity_forms/<form id>-<wp_hash>/, its
	// YYYY/MM/ and tmp/. Not its export/ (entry CSVs an interrupted export
	// leaves behind) or logs/ (debug logs, often with entry data).
	formsRE  = regexp.MustCompile(`^(sites/\d+/)?gravity_forms/\d+-[0-9a-f]{32}/`)
	blogRE   = regexp.MustCompile(`^sites/(\d+)/`)
	tokensRE = regexp.MustCompile(`\p{L}+`)

	// Files under uploads a plugin writes and serves on purpose, by exact path
	// and type, and the plugin folders that own them: not flagged while one is
	// active on that site, flagged once it's gone (left behind with nothing
	// using them). Anything else in the same folder is judged as usual, and so
	// is a name that suggests people's data. Complianz serves its consent
	// vendor lists, CSS and proof-of-consent PDFs; product feed plugins' feeds
	// are fetched by Google and Meta; Rank Math caches its XML sitemaps; WP All
	// Export's scheduled exports feed other systems. WP All Import's folder
	// isn't here: it holds whatever was uploaded to import, people's data too.
	pluginUploads = []struct {
		path    *regexp.Regexp
		plugins []string
	}{
		{regexp.MustCompile(`^complianz/.+\.(css|js|json|pdf)$`), []string{"complianz-gdpr", "complianz-gdpr-premium"}},
		{regexp.MustCompile(`^woo-product-feed-pro/(xml|csv|txt|tsv)/[^/]+\.(xml|csv|txt|tsv)$`), []string{"woo-product-feed-pro"}},
		{regexp.MustCompile(`^woo-feed/[a-z0-9_-]+/(xml|csv|tsv|txt|json)/[^/]+\.(xml|csv|tsv|txt|json)$`),
			[]string{"webappick-product-feed-for-woocommerce", "webappick-product-feed-for-woocommerce-pro"}},
		{regexp.MustCompile(`^rank-math/rank_math_[0-9a-f]{32}\.xml$`), []string{"seo-by-rank-math", "seo-by-rank-math-pro"}},
		{regexp.MustCompile(`^wpallexport/exports/[0-9a-f]{32}/[^/]+\.(csv|xml|json|zip|xlsx?)$`), []string{"wp-all-export-pro", "wp-all-export"}},
	}

	// Gravity Forms' debug logs: <add-on>_<random token>[_<rotation time>].txt.
	// The token keeps them from being guessed, so a served one is for review,
	// not urgent; one without it is judged like any other file.
	gfLogRE = regexp.MustCompile(`^(sites/\d+/)?gravity_forms/logs/[a-z0-9_-]+_[0-9a-f]{40}(_\d{12,14})?\.txt$`)

	// WP All Import's copies of a URL import's feed: each run downloads it to
	// wpallimport/uploads/<new random folder>/<unix time>.xml (or .csv, and a
	// .tmp pair while it converts). An uploaded import file keeps its own
	// name, so it isn't matched and is judged like any other file.
	wpaiFeedRE = regexp.MustCompile(`^(sites/\d+/)?wpallimport/uploads/[0-9a-f]{32}/\d{9,}(\.tmp_?)?\.(xml|csv|json|txt)$`)

	// Words in a file name that suggest people's data, in English, Finnish
	// and Swedish: a word starting with one of personalStems, or one of
	// personalWords. Whole words only, so "User Guide", a surname like Hauser
	// and "order form" don't count; "users", "orders" and "asiakkaat" do.
	personalStems = []string{
		"asiaka", "asiakka", "customer", "member", "jasen", "jäsen", "medlem", "tilaus", "tilauks",
		"bestallning", "beställning", "export", "hakemu", "ansokan", "ansökan", "applicant",
		"invoice", "lasku", "faktur", "henkilö", "henkilo", "personuppgift", "kund", "backup",
		"varmuuskop", "dump", "gdpr", "newsletter", "uutiskirje", "subscriber", "contacts",
		"yhteystied", "kontakter", "sähköpost", "sahkopost", "osallistuj", "deltagar",
		"participant", "registration", "ilmoittautu", "anmälning", "anmalning", "userlist",
	}
	personalWords = map[string]bool{"cv": true, "users": true, "orders": true, "emails": true, "personal": true}

	// toolingRE are a repo's code-checker configs: settings, never people's data.
	toolingRE = regexp.MustCompile(`(?i)^\.?(phpcs|phpunit|phpstan|psalm)\.xml(\.dist)?$`)
)

// personal: the file name has a word suggesting people's data.
func personal(name string) bool {
	for _, w := range tokensRE.FindAllString(strings.ToLower(name), -1) {
		if personalWords[w] || slices.ContainsFunc(personalStems, func(s string) bool { return strings.HasPrefix(w, s) }) {
			return true
		}
	}
	return false
}

func dataType(p string) string {
	for _, t := range typeRE {
		if t.re.MatchString(p) {
			return t.typ
		}
	}
	return "document"
}

// Candidates are the hasher's data files worth asking the public URL about:
// anything risky by type, and documents outside the media library (or in it
// under a name that suggests people's data). Files the checkout's install
// has at the same path are the release's own; with no install or a checkout
// at another commit, the files git tracks at the deployed one are
// (Repo.Tracked), and
// what Composer installs (plugins, vendor) is only counted. notes say what
// was only counted. Pure and deterministic: the probes ask about these
// paths, and the exposed check joins their answers back to them. site (nil
// when the collector didn't run) says which documents are media library
// attachments: a site without year/month folders keeps them in uploads' root.
func Candidates(f *FileFacts, repo *Repo, site *SiteFacts) (out []Candidate, notes []string) {
	if f == nil {
		return nil, nil
	}
	attached := site.media()
	uploads := f.Content + "/uploads/"
	compare := repo != nil && repo.Dir != "" && !stale(f, repo)
	var tracked map[string]bool
	// The checkout's own commit's list when it's production's (or that's
	// unknown), else the deployed commit's when LoadTracked got it.
	if repo != nil && !compare && repo.TrackedAt != "" && (!stale(f, repo) || strings.HasPrefix(repo.TrackedAt, f.Revision)) {
		tracked = repo.Tracked
	}
	var media, forms, unchecked, declared, jsons, tooling int
	var oldestForm int64
	for _, d := range f.Data {
		p, name := d.Path, path.Base(d.Path)
		if name == "wp-config.php" || name == "wp-config-sample.php" {
			continue
		}
		inUploads := strings.HasPrefix(p, uploads)
		if !inUploads {
			if compare {
				if repo.Has(p) {
					continue
				}
			} else if tracked[p] {
				continue
			} else if shipped(p, f.Content) {
				unchecked++
				continue
			}
		}
		t := dataType(p)
		rest := strings.TrimPrefix(p, uploads)
		doc := t == "document" || t == "archive"
		isMedia := inUploads && doc && (mediaRE.MatchString(rest) || attached[path.Clean(rest)])
		why := ""
		switch {
		case !inUploads && t == "document":
			why = "outside the media library"
		case !inUploads:
			why = t + " in the docroot"
		case formsRE.MatchString(rest) && doc:
			forms++
			if oldestForm == 0 || d.Mtime < oldestForm {
				oldestForm = d.Mtime
			}
			continue
		case isMedia && !personal(name):
			media++
			continue
		case inUploads && doc && repo.publicUpload(rest):
			declared++
			continue
		case t == "document" && strings.HasSuffix(strings.ToLower(name), ".json") && !personal(name):
			jsons++ // plugins' own data and caches; an export with a telling name still counts
			continue
		case t == "document" && toolingRE.MatchString(name):
			tooling++
			continue
		case isMedia:
			why = "a media library upload whose name suggests people's data"
		case personal(name):
			why = "the name suggests people's data"
		case doc && !strings.Contains(rest, "/"):
			why = "in the uploads folder itself, not the media library"
		case doc:
			why = "in a plugin's folder under uploads, not the media library"
		default:
			why = t + " under uploads"
		}
		out = append(out, Candidate{DataFile: d, Type: t, Why: why, Media: isMedia})
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		if r := typeRank[a.Type] - typeRank[b.Type]; r != 0 {
			return r
		}
		return strings.Compare(a.Path, b.Path)
	})
	if n := len(out); n > MaxCandidates {
		notes = append(notes, fmt.Sprintf("%d more candidate files weren't checked (over %d)", n-MaxCandidates, MaxCandidates))
		out = out[:MaxCandidates]
	}
	for _, n := range []struct {
		count int
		text  string
	}{
		{media, "%d documents in the media library not checked: uploaded on purpose, no name suggests people's data"},
		{declared, "%d files under uploads the repo's data-audit.json declares public not checked"},
		{jsons, "%d JSON files under uploads not checked: plugins' own data, no name suggests people's data"},
		{tooling, "%d code-checker configs (phpcs.xml, phpunit.xml and the like) not checked: settings, not people's data"},
		{unchecked, "%d data files in plugins, themes and core not checked: no install of the deployed commit to tell the release's own from added ones"},
	} {
		if n.count > 0 {
			notes = append(notes, fmt.Sprintf(n.text, n.count))
		}
	}
	if forms > 0 {
		notes = append(notes, fmt.Sprintf("%d Gravity Forms uploads (public to anyone with the link), the oldest from %s: worth a retention policy", forms, day(oldestForm)))
	}
	return out, notes
}

// exposed: a file the public URL hands out is urgent (one flag per plugin
// folder under uploads), so is a listed folder; a risky file the server only
// keeps is for review; blocked logs and documents are only counted, and so
// are documents in an active plugin's own uploads folder (pluginUploads).
func (c *checker) exposed() {
	f, w := c.in.Facts.Files, c.in.Facts.Web
	cands, notes := Candidates(f, c.in.Repo, c.in.Facts.Site)
	for _, n := range notes {
		c.info("%s", n)
	}
	uploads := f.Content + "/uploads/"
	blocked := map[string]int{}
	owned := map[string]int{}
	linked := 0
	folders := map[string][]Candidate{}
	gfLogs := map[string][]Candidate{}
	wpaiFeeds := map[string][]Candidate{}
	for _, cd := range cands {
		if p := c.uploadsOwner(cd.Path, uploads); p != "" && (cd.Type == "document" || cd.Type == "archive") {
			owned[p]++
			continue
		}
		if rest, ok := strings.CutPrefix(cd.Path, uploads); ok && gfLogRE.MatchString(rest) {
			gfLogs[path.Dir(cd.Path)] = append(gfLogs[path.Dir(cd.Path)], cd)
			continue
		}
		if rest, ok := strings.CutPrefix(cd.Path, uploads); ok && wpaiFeedRE.MatchString(rest) {
			blog, prefix := "1", ""
			if m := blogRE.FindStringSubmatch(rest); m != nil {
				blog, prefix = m[1], m[0]
			}
			if active := c.activeFolders(blog); active["wp-all-import-pro"] || active["wp-all-import"] {
				k := uploads + prefix + "wpallimport/uploads"
				wpaiFeeds[k] = append(wpaiFeeds[k], cd)
				continue
			}
		}
		a, asked := w.Files[cd.Path]
		// A document a published page or its fields link to is public on
		// purpose: counted, unless its name suggests people's data.
		if rest, ok := strings.CutPrefix(cd.Path, uploads); ok && asked && a.Served() && (cd.Type == "document" || cd.Type == "archive") &&
			!personal(path.Base(cd.Path)) && c.linkedDoc(rest) {
			linked++
			continue
		}
		at := fmt.Sprintf("%s (%d bytes, %s)", cd.Path, cd.Size, day(cd.Mtime))
		id := "exposed:" + idPart(cd.Path) + ":" + short(fmt.Sprint(cd.Size), fmt.Sprint(cd.Mtime))
		switch {
		case !asked:
			c.problem("%s wasn't asked about", cd.Path)
		case a.Served() && !cd.Media && pluginFolder(cd.Path, uploads) != "":
			g := pluginFolder(cd.Path, uploads)
			folders[g] = append(folders[g], cd)
		case a.Served() && cd.Media:
			c.flag(Flag{ID: id, Severity: Review, Kind: KindExposed,
				Message: cd.Type + " anyone can download (" + cd.Why + "): check it's meant to be public", Untrusted: at})
		case a.Served():
			c.flag(Flag{ID: id, Severity: Urgent, Kind: KindExposed, Message: cd.Type + " anyone can download (" + cd.Why + ")", Untrusted: at})
		case a.Status == 200 || a.Status == 206:
			c.flag(Flag{ID: id, Severity: Review, Kind: KindExposed,
				Message: cd.Type + ": its URL answers 200 with a web page, open it to check (" + cd.Why + ")", Untrusted: at})
		case a.Err != "":
			c.flag(Flag{ID: id, Severity: Review, Kind: KindExposed, Message: cd.Type + ": its public URL couldn't be checked: " + a.Err, Untrusted: at})
		case cd.Type == "log" || cd.Type == "document":
			blocked[cd.Type]++
		default:
			c.flag(Flag{ID: id, Severity: Review, Kind: KindExposed,
				Message: fmt.Sprintf("%s on the server, not served (HTTP %d): delete it if nothing needs it", cd.Type, a.Status), Untrusted: at})
		}
	}
	// One flag per plugin folder, its ID covering every file in it, so
	// accepting holds until any of them changes or a new one appears.
	for _, g := range slices.Sorted(maps.Keys(folders)) {
		fs := folders[g]
		var sig, list []string
		types := map[string]int{}
		for _, cd := range fs {
			sig = append(sig, cd.Path, fmt.Sprint(cd.Size), fmt.Sprint(cd.Mtime))
			types[cd.Type]++
			if len(list) < 20 {
				list = append(list, strings.TrimPrefix(cd.Path, g+"/"))
			}
		}
		if len(fs) > len(list) {
			list = append(list, fmt.Sprintf("… %d more", len(fs)-len(list)))
		}
		var what []string
		for _, t := range slices.Sorted(maps.Keys(types)) {
			what = append(what, fmt.Sprintf("%d %s", types[t], t))
		}
		c.flag(Flag{ID: "exposed:" + idPart(g) + ":" + short(sig...), Severity: Urgent, Kind: KindExposed,
			Message:   fmt.Sprintf("%d files anyone can download in a plugin's folder under uploads (%s)", len(fs), strings.Join(what, ", ")),
			Untrusted: g + ": " + strings.Join(list, ", ")})
	}
	// Gravity Forms' logs, served or not: logging switched on (or old logs
	// left) keeps form submissions on the server. One review flag per folder,
	// keyed on the folder alone: a log in use grows and rotates, so an id over
	// its files would change daily and no accept would hold.
	for _, d := range slices.Sorted(maps.Keys(gfLogs)) {
		fs := gfLogs[d]
		var names []string
		served := 0
		var size int64
		for _, cd := range fs {
			names = append(names, path.Base(cd.Path))
			size += cd.Size
			if a := w.Files[cd.Path]; a.Served() {
				served++
			}
		}
		where := "the web server doesn't serve them"
		if served > 0 {
			where = fmt.Sprintf("%d served to anyone who has their random file names", served)
		}
		c.flag(Flag{ID: "gf-logs:" + idPart(d), Severity: Review, Kind: KindExposed,
			Message: fmt.Sprintf("Gravity Forms logging is on, or its old logs are left: %d log files (%d KB) that can hold form submissions, %s; turn logging off once debugging is done and delete them",
				len(fs), size/1024, where),
			Untrusted: d + ": " + strings.Join(names, ", ")})
	}
	// WP All Import's feed copies: one review flag per site, keyed on its
	// wpallimport/uploads alone, since every run writes a new file in a new
	// folder and an id over the files would change with each import.
	for _, d := range slices.Sorted(maps.Keys(wpaiFeeds)) {
		fs := wpaiFeeds[d]
		var names []string
		served := 0
		var newest int64
		for _, cd := range fs {
			names = append(names, strings.TrimPrefix(cd.Path, d+"/"))
			newest = max(newest, cd.Mtime)
			if a := w.Files[cd.Path]; a.Served() {
				served++
			}
		}
		c.flag(Flag{ID: "wpai-feeds:" + idPart(d), Severity: Review, Kind: KindExposed,
			Message: fmt.Sprintf("%d copies of feeds WP All Import downloaded for its URL imports (newest %s), %d served to anyone with the link: check each URL import reads public data, like a job or product feed",
				len(fs), day(newest), served),
			Untrusted: d + ": " + strings.Join(names, ", ")})
	}
	for _, t := range slices.Sorted(maps.Keys(blocked)) {
		c.info("%d %ss on the server that the public URL doesn't serve", blocked[t], t)
	}
	if linked > 0 {
		c.info("%d downloadable documents under uploads that published pages link to: public on purpose, not flagged", linked)
	}
	for _, p := range slices.Sorted(maps.Keys(owned)) {
		c.info("%d files in %s's own uploads folder not checked: the plugin is active", owned[p], p)
	}
	for _, d := range slices.Sorted(maps.Keys(w.Listings)) {
		if l := w.Listings[d]; l.Listed {
			c.flag(Flag{ID: "listing:" + idPart(d), Severity: Urgent, Kind: KindExposed, Message: "the web server lists this folder's files", Untrusted: d})
		}
	}
}

// pluginFolder is the folder a served file is grouped under: the first two
// folders below uploads (and a multisite's sites/<id>/), e.g.
// web/app/uploads/wpallexport/exports; "" outside uploads or in its root.
func pluginFolder(p, uploads string) string {
	rest, ok := strings.CutPrefix(p, uploads)
	if !ok {
		return ""
	}
	prefix := ""
	if m := blogRE.FindString(rest); m != "" {
		prefix, rest = m, rest[len(m):]
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return ""
	}
	return uploads + prefix + strings.Join(parts[:min(2, len(parts)-1)], "/")
}

// uploadsOwner is the active plugin that writes and serves p on purpose
// (pluginUploads), on that file's site or network-wide; "" when there's none,
// p's name suggests people's data, or no collector ran to say which plugins
// are active.
func (c *checker) uploadsOwner(p, uploads string) string {
	s := c.in.Facts.Site
	rest, ok := strings.CutPrefix(p, uploads)
	if s == nil || !ok {
		return ""
	}
	blog := "1"
	if m := blogRE.FindStringSubmatch(rest); m != nil {
		blog, rest = m[1], rest[len(m[0]):]
	}
	if personal(path.Base(rest)) {
		return ""
	}
	for _, u := range pluginUploads {
		if !u.path.MatchString(rest) {
			continue
		}
		for _, f := range append(slices.Clone(s.ActivePlugins[blog]), s.ActivePlugins["network"]...) {
			if slices.Contains(u.plugins, pluginName(f)) {
				return pluginName(f)
			}
		}
	}
	return ""
}

// shipped is a path a deploy writes: plugins, themes, mu-plugins, core, vendor.
func shipped(p, content string) bool {
	for _, d := range []string{content + "/plugins/", content + "/themes/", content + "/mu-plugins/", "web/wp/", "wp-includes/", "wp-admin/", "vendor/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// UploadsBlog is the multisite blog id an uploads path belongs to
// (uploads/sites/<id>/), "" for the main site's.
func UploadsBlog(p, content string) string {
	if m := blogRE.FindStringSubmatch(strings.TrimPrefix(p, content+"/uploads/")); m != nil {
		return m[1]
	}
	return ""
}
