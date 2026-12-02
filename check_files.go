package audit

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Deploys delete these to hide the WordPress version; missing is fine.
var removedOnPurpose = regexp.MustCompile(`File doesn't exist: (readme\.html|license\.txt|wp-config-sample\.php)$`)

// coreFileLine is a core verify-checksums warning about a file.
var coreFileLine = regexp.MustCompile(`File (doesn't verify against checksum|should not exist|doesn't exist): `)

// Kinsta installs its own must-use plugin on every site.
var hostMuPlugins = map[string]bool{"kinsta-mu-plugins": true, "kinsta-mu-plugins.php": true}

// jetpackWAF are the files Jetpack's firewall writes below the content
// folder while it's on: its bootstrap and its rule and IP-list files.
var jetpackWAF = regexp.MustCompile(`^jetpack-waf/(bootstrap|rules/(rules|allow-ip|block-ip|automatic-rules))\.php$`)

// files: PHP under uploads; plugins, mu-plugins and drop-ins the repo
// doesn't deploy; every other PHP file against a composer install of the
// deployed commit, or wordpress.org's checksums when there's none.
func (c *checker) files() {
	f, repo := c.in.Facts.Files, c.in.Repo
	uploads := f.Content + "/uploads/"
	paths := slices.Sorted(maps.Keys(f.Files))
	active, cached := c.activeFolders(""), map[string]int{}
	// A server that refuses to run PHP in uploads makes these leftovers, not a
	// way in: one review flag for them all, its ID covering every file.
	w := c.in.Facts.Web
	refused := w != nil && w.UploadsPHP != nil && w.UploadsPHP.Status == 403
	var inert []string
	for _, p := range paths {
		if rest, ok := strings.CutPrefix(p, uploads); ok && !f.Silence[p] {
			// An active plugin's compiled cache, in exactly its shape (WPML's
			// Twig templates): counted, not flagged.
			if pl := ownedPHP(active, rest); pl != "" {
				cached[pl]++
				continue
			}
			v := f.Files[p]
			if refused {
				inert = append(inert, rest)
				continue
			}
			c.flag(Flag{ID: "upload-php:" + idPart(rest) + ":" + firstN(v, 16), Severity: Urgent, Kind: KindFile,
				Message: "executable file under uploads", Untrusted: rest + " (sha256 " + v + ")"})
		}
	}
	if len(inert) > 0 {
		var sig []string
		for _, rest := range inert {
			sig = append(sig, rest+"="+f.Files[uploads+rest])
		}
		list := inert
		if len(list) > 20 {
			list = append(slices.Clone(list[:20]), fmt.Sprintf("… %d more", len(inert)-20))
		}
		c.flag(Flag{ID: "upload-php:" + short(sig...), Severity: Review, Kind: KindFile,
			Message:   fmt.Sprintf("%d PHP files under uploads; the server refuses to run PHP there, so delete them if nothing needs them", len(inert)),
			Untrusted: strings.Join(list, ", ")})
	}
	for _, pl := range slices.Sorted(maps.Keys(cached)) {
		c.info("%d PHP files under uploads are %s's compiled cache, in its own shape: not flagged", cached[pl], pl)
	}
	switch {
	case repo == nil:
		c.problem("no repo to compare with: plugins and PHP files not checked")
		return
	case stale(f, repo):
		// What the checkout deploys says nothing about production's commit.
		c.problem("plugins and PHP files not compared: production runs %s, the checkout is at %.12s", firstN(f.Revision, 12), repo.Revision)
		return
	}
	undeployed := c.undeployed(f, repo, paths)
	switch {
	case repo.Local != nil:
		if f.Revision == "" {
			c.info("the deployed commit is unknown (no REVISION file, no deploy run found): PHP files compared with the checkout as it is")
		}
		c.release(f, repo, paths, undeployed)
	case c.in.Facts.Site != nil:
		c.problem("PHP files not compared with the deployed commit: %s", repo.LocalWhy)
		c.checksums(c.in.Facts.Site.Checksums, repo)
		c.packages(f, repo)
	default:
		c.problem("PHP files not verified: %s, and the collector (wordpress.org's checksums) didn't run", repo.LocalWhy)
		c.packages(f, repo)
	}
}

// packages checks the plugins composer.lock installs from a GitHub package
// against its archive at the locked ref, as checksums does wordpress.org's:
// a PHP file changed or added is flagged, a missing one noted. A package that isn't on
// GitHub, is patched on install, or wasn't a public download isn't checked.
func (c *checker) packages(f *FileFacts, repo *Repo) {
	var skipped []string
	for _, name := range slices.Sorted(maps.Keys(repo.Packages)) {
		p := repo.Packages[name]
		got, fetched := c.in.Facts.Packages[name]
		switch {
		case p.Repo == "":
			skipped = append(skipped, name+" (not on GitHub)")
			continue
		case p.Patched:
			skipped = append(skipped, name+" (patched)")
			continue
		case !fetched:
			skipped = append(skipped, name+" (not fetched)")
			continue
		case got.Err != "":
			skipped = append(skipped, name+" ("+got.Err+")")
			continue
		}
		dir := f.Content + "/plugins/" + name + "/"
		var onSite []string
		for _, path := range slices.Sorted(maps.Keys(f.Files)) {
			if strings.HasPrefix(path, dir) {
				onSite = append(onSite, path)
			}
		}
		if len(onSite) == 0 {
			skipped = append(skipped, name+" (no PHP files on the site)")
			continue
		}
		fail := func(file, msg string) {
			c.flag(Flag{ID: "plugin-checksum:" + idPart(name) + ":" + idPart(file), Severity: Urgent, Kind: KindChecksum,
				Message: "plugin file fails its checksum against its GitHub package", Untrusted: name + "/" + file + ": " + msg + " (" + p.Repo + "@" + firstN(p.Ref, 12) + ")"})
		}
		for _, path := range onSite {
			file := strings.TrimPrefix(path, dir)
			want, shipped := got.Files[file]
			switch {
			case !shipped && f.Shapes[path]:
				// a built asset manifest the hasher found pure data
			case !shipped:
				fail(file, "File was added")
			case want != f.Files[path]:
				fail(file, "Checksum does not match")
			}
		}
		// A file the archive has and the site doesn't is no tampering (an
		// install that leaves tests out, say): a note, not a flag.
		var missing []string
		for _, file := range slices.Sorted(maps.Keys(got.Files)) {
			if _, ok := f.Files[dir+file]; !ok && phpFile.MatchString(file) {
				missing = append(missing, file)
			}
		}
		if len(missing) > 0 {
			c.info("%s: %d PHP file(s) of its GitHub package aren't on the site (%s)", name, len(missing), strings.Join(missing[:min(len(missing), 3)], ", "))
		}
	}
	if len(skipped) > 0 {
		c.info("plugin files not checked against their Composer package: %s", strings.Join(skipped, ", "))
	}
}

// undeployed flags each plugin, mu-plugin and drop-in on the site that the
// repo doesn't deploy, once as a whole; it returns them ("kind name").
func (c *checker) undeployed(f *FileFacts, repo *Repo, paths []string) map[string]bool {
	units := map[string]bool{}
	for _, p := range paths {
		kind, name := placed(p, f.Content)
		want := map[string]map[string]bool{"plugin": repo.Plugins, "mu-plugin": repo.MuPlugins, "dropin": repo.Dropins}[kind]
		if want == nil || want[name] || (kind == "mu-plugin" && hostMuPlugins[name]) || units[kind+" "+name] {
			continue
		}
		units[kind+" "+name] = true
		c.flag(Flag{ID: kind + ":" + idPart(name), Severity: Urgent, Kind: KindFile,
			Message: kind + " on the site that the repo doesn't deploy", Untrusted: name})
	}
	return units
}

// release compares every PHP file outside uploads with the local install,
// and one that differs in a git-sourced plugin with composer.lock's ref:
// one flag per package or theme, its ID covering every differing file, so
// accepting it holds until any of them changes again.
func (c *checker) release(f *FileFacts, repo *Repo, paths []string, undeployed map[string]bool) {
	content := f.Content
	type diff struct{ changed, extra []string }
	diffs := map[string]*diff{}
	skipped := map[string]int{}
	edited := map[string]int{} // files production has as composer.lock's ref has them, the checkout not
	for _, p := range paths {
		if strings.HasPrefix(p, content+"/uploads/") {
			continue
		}
		kind, name := placed(p, content)
		if undeployed[kind+" "+name] || (kind == "mu-plugin" && hostMuPlugins[name]) {
			continue // flagged as a whole, or the host's
		}
		u := unit(p, content)
		lv, ok := repo.Local[p]
		pure, shaped := f.Shapes[p]
		switch {
		case ok && lv == f.Files[p]:
			continue
		case shaped && pure && u == content+"/wflogs":
			skipped["Wordfence firewall data files, behind exit and __halt_compiler()"]++
			continue
		case shaped && pure:
			skipped["built asset manifests (*.asset.php) the hasher found pure data"]++
			continue
		case shaped && u == content+"/wflogs":
			c.flag(Flag{ID: "wflogs-shape:" + idPart(p) + ":" + firstN(f.Files[p], 16), Severity: Urgent, Kind: KindRelease,
				Message: "Wordfence data file that doesn't start with its exit and __halt_compiler() line: check it for added code", Untrusted: p})
			continue
		case shaped:
			c.flag(Flag{ID: "asset-shape:" + idPart(p) + ":" + firstN(f.Files[p], 16), Severity: Urgent, Kind: KindRelease,
				Message: "built asset manifest (*.asset.php) that isn't pure data: WordPress runs it, check it for added code", Untrusted: p})
			continue
		case !ok && p == content+"/wflogs/rules.php":
			skipped["Wordfence's compiled firewall rules (wflogs/rules.php): generated from its downloaded rule set, can't be compared"]++
			continue
		case !ok && jetpackWAF.MatchString(strings.TrimPrefix(p, content+"/")) && (c.activeFolders("")["jetpack"] || c.activeFolders("")["jetpack-protect"]):
			skipped["Jetpack's firewall files (jetpack-waf/): generated from its rule set and IP lists while its firewall is on, can't be compared"]++
			continue
		case u == content+"/languages":
			skipped["translation files WordPress updates itself (languages)"]++
			continue
		case !ok && (u == content+"/cache" || strings.Contains(p, "/storage/framework/")):
			skipped["caches the site compiles itself (cache/, Acorn's storage/framework/)"]++
			continue
		case !ok && (strings.Contains(p, "/build/") || strings.Contains(p, "/dist/") && strings.HasSuffix(p, ".asset.php")):
			skipped["built files the checkout hasn't built (build/, dist/*.asset.php)"]++
			continue
		case repo.AtLock(p, f.Files[p]):
			edited[u]++
			continue
		}
		d := diffs[u]
		if d == nil {
			d = &diff{}
			diffs[u] = d
		}
		if ok {
			d.changed = append(d.changed, p)
		} else {
			d.extra = append(d.extra, p)
		}
	}
	for _, u := range slices.Sorted(maps.Keys(diffs)) {
		d := diffs[u]
		all := append(slices.Clone(d.changed), d.extra...)
		var sig []string
		for _, p := range all {
			sig = append(sig, p+"="+f.Files[p])
		}
		slices.Sort(sig)
		if len(all) > 5 {
			all = append(all[:5], fmt.Sprintf("and %d more", len(all)-5))
		}
		c.flag(Flag{ID: "release:" + idPart(u) + ":" + short(sig...), Severity: Urgent, Kind: KindRelease,
			Message:   fmt.Sprintf("PHP files differ from the deployed commit: %d changed, %d not in the release", len(d.changed), len(d.extra)),
			Untrusted: u + ": " + strings.Join(all, ", ")})
	}
	for _, what := range slices.Sorted(maps.Keys(skipped)) {
		c.info("%d PHP file(s) not compared: %s", skipped[what], what)
	}
	for _, u := range slices.Sorted(maps.Keys(edited)) {
		c.info("%s: %d PHP file(s) match composer.lock's ref but not the checkout's install, which was edited: compared with the ref", u, edited[u])
	}
	// The collector runs core, mu-plugins, drop-ins and the site's wp-cli; the
	// hasher doesn't. When those differ, the collector's answers are suspect.
	var ran []string
	for u := range diffs {
		if loadsWithCollector(u, content) {
			ran = append(ran, u)
		}
	}
	for k := range undeployed {
		if strings.HasPrefix(k, "mu-plugin ") || strings.HasPrefix(k, "dropin ") {
			ran = append(ran, k)
		}
	}
	if len(ran) > 0 {
		slices.Sort(ran)
		c.problem("code the collector loads differs from the release (%s): its accounts, options and content findings could be forged; trust the file flags, not those", strings.Join(ran, ", "))
	}
}

// checksums judges wordpress.org's checksums, the fallback when there's no
// local install to compare with.
func (c *checker) checksums(cs Checksums, repo *Repo) {
	if cs.Skipped {
		c.problem("wordpress.org checksums weren't fetched either: core and plugins unverified this time")
		return
	}
	if !repo.PatchedCore {
		for _, l := range cs.Core {
			switch {
			case removedOnPurpose.MatchString(l), strings.Contains(l, "installation doesn't verify against checksums"):
				// deliberate, or the summary line: the file warnings around it are the findings
			case coreFileLine.MatchString(l):
				c.flag(Flag{ID: "core-checksum:" + short(l), Severity: Urgent, Kind: KindChecksum, Message: "WordPress core file fails its checksum", Untrusted: l})
			default: // the check itself failed (no checksums from wordpress.org, say): not a finding
				c.problem("core checksums: %s", l)
			}
		}
	}
	// Only a plugin composer.lock installs from wordpress.org has to match its
	// checksums there: one from another package (premium, the vendor's own
	// build of a free plugin) shares the slug, not the files.
	notWPOrg := map[string]bool{}
	var missing []string
	for _, p := range cs.Plugins {
		if !slices.Contains(repo.WPOrgPlugins, p.Plugin) {
			notWPOrg[p.Plugin] = true
			continue
		}
		if repo.PatchedPlugins[p.Plugin] {
			continue
		}
		// A file the release has and the site doesn't is no tampering (a
		// package that leaves its composer.json out, say): a note, as packages
		// does for GitHub archives.
		if p.Message == "File is missing" {
			missing = append(missing, p.Plugin+"/"+p.File)
			continue
		}
		c.flag(Flag{ID: "plugin-checksum:" + idPart(p.Plugin) + ":" + idPart(p.File), Severity: Urgent, Kind: KindChecksum,
			Message: "plugin file fails its wordpress.org checksum", Untrusted: p.Plugin + "/" + p.File + ": " + p.Message})
	}
	if len(missing) > 0 {
		c.info("%d plugin file(s) of their wordpress.org release aren't on the site (%s)", len(missing), strings.Join(missing[:min(len(missing), 3)], ", "))
	}
	if n := cs.PluginsSkipped; n > 0 {
		c.info("%d plugin(s) have no wordpress.org checksums (premium or custom), so their files weren't verified", n)
	}
	if len(notWPOrg) > 0 {
		c.info("wordpress.org checksums not judged for plugins composer.lock doesn't install from wordpress.org: %s", strings.Join(slices.Sorted(maps.Keys(notWPOrg)), ", "))
	}
}

// HasUploadsPHP reports whether the hasher found PHP under uploads that
// isn't a silence file: then the probes ask whether the server runs it.
func HasUploadsPHP(f *FileFacts) bool {
	if f == nil {
		return false
	}
	uploads := f.Content + "/uploads/"
	for p := range f.Files {
		if strings.HasPrefix(p, uploads) && !f.Silence[p] {
			return true
		}
	}
	return false
}

// stale: the checkout is at another commit than production, so it says
// nothing about which files production's release ships.
func stale(f *FileFacts, repo *Repo) bool {
	return repo != nil && f.Revision != "" && repo.Revision != "" &&
		!strings.HasPrefix(repo.Revision, f.Revision) && !strings.HasPrefix(f.Revision, repo.Revision)
}

// loadsWithCollector reports whether unit u runs when the collector does:
// core, mu-plugins, drop-ins and the site's own wp-cli.
func loadsWithCollector(u, content string) bool {
	switch {
	case u == "core", u == content+"/mu-plugins", strings.HasPrefix(u, content+"/mu-plugins/"), strings.HasPrefix(u, "vendor/wp-cli/"):
		return true
	}
	rest, ok := strings.CutPrefix(u, content+"/")
	return ok && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".php")
}

// placed says what p is under content: a plugin, mu-plugin or drop-in and
// its name (its folder, or the file for a single-file one); "" for the rest.
func placed(p, content string) (kind, name string) {
	rest, ok := strings.CutPrefix(p, content+"/")
	if !ok {
		return "", ""
	}
	parts := strings.SplitN(rest, "/", 3)
	switch {
	case len(parts) == 1:
		return "dropin", parts[0]
	case parts[0] == "plugins" && parts[1] != "index.php":
		return "plugin", parts[1]
	case parts[0] == "mu-plugins" && parts[1] != "index.php":
		return "mu-plugin", parts[1]
	}
	return "", ""
}

// unit is what a differing file belongs to, one flag per unit: a plugin,
// mu-plugin, theme or vendor package, core, or a content subfolder.
func unit(p, content string) string {
	parts := strings.Split(p, "/")
	if rest, ok := strings.CutPrefix(p, content+"/"); ok {
		sub := strings.Split(rest, "/")
		switch {
		case len(sub) == 1:
			return p
		case (sub[0] == "plugins" || sub[0] == "mu-plugins" || sub[0] == "themes") && len(sub) > 2:
			return content + "/" + sub[0] + "/" + sub[1]
		}
		return content + "/" + sub[0]
	}
	switch {
	case parts[0] == "vendor" && len(parts) > 3:
		return strings.Join(parts[:3], "/")
	case parts[0] == "web" && len(parts) > 1 && parts[1] == "wp", parts[0] == "wp-includes", parts[0] == "wp-admin":
		return "core"
	}
	return parts[0]
}
