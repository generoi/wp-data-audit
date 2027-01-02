package audit

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ContentDir is where a Bedrock repo keeps plugins, mu-plugins and drop-ins.
const ContentDir = "web/app"

// SettingsFile is the repo's own audit settings, at its root:
//
//	{
//	    "public_roles": {"members.example": ["subscriber"]},
//	    "client_domains": ["client.example"],
//	    "public_uploads": ["models/product-3d", "price-list.pdf"],
//	    "inactive_plugins": ["library-plugin"],
//	    "login_countries": {"12": ["PK"]},
//	    "necessary_cookies": {"pll_language": "Polylang's language choice"},
//	    "tags": {"client.example": ["GTM-ABC1234"]}
//	}
//
// public_roles keys are a site's host or, on a multisite, its blog id.
// public_uploads are folders or files under uploads served on purpose;
// inactive_plugins are plugin folders installed but never activated on
// purpose (another plugin loads them as a library); login_countries are
// countries beyond the allowed ones that an account, by user id, logs in
// from on purpose; necessary_cookies are the strictly necessary cookies the
// home page sets before consent, by name (or a prefix ending in *), each
// with why; client_manages_network_sites is true on a multisite whose client
// creates, renames and staffs its network's sites themselves; tags are the
// Google tag IDs each site's home page names, by its home URL without the
// scheme, [] for a site with none. A file of its own, not
// composer.json: Composer's lock hash covers `extra`.
const SettingsFile = "data-audit.json"

// Repo is what the site's repo says: what it deploys (plugin, mu-plugin and
// drop-in names, and what carries a patch, whose checksums are expected to
// fail) and its SettingsFile: the roles anyone can get per site and the
// client's email domains.
type Repo struct {
	Plugins, MuPlugins, Dropins map[string]bool
	PatchedPlugins              map[string]bool
	PatchedCore                 bool
	PublicRoles                 map[string][]string
	ClientDomains               []string
	// PublicUploads are folders or files under uploads ("models/product-3d",
	// or "sites/2/…" on a multisite) whose documents are public on purpose.
	PublicUploads []string
	// InactivePlugins are plugin folders installed but inactive on purpose.
	InactivePlugins []string
	// LoginCountries are ISO codes, by user id ("12"), an account logs in
	// from on purpose beyond the policy's allowed countries.
	LoginCountries map[string][]string
	// NecessaryCookies are cookie names (or prefixes ending in *) the home
	// page sets before consent on purpose, each with why.
	NecessaryCookies map[string]string
	// ClientManagesNetworkSites: on a multisite, the client creates, renames
	// and staffs the network's sites, so a new site's options, URL moves
	// within the network's domains and a super admin's roles aren't news.
	ClientManagesNetworkSites bool
	// Tags are the Google tag IDs (GTM-…, G-…) each site's home page should
	// name, by its home URL without the scheme ("client.example/sv"). Nil
	// when the file declares none.
	Tags map[string][]string
	// WPOrgPlugins are the wordpress.org slugs of the plugins it deploys
	// from wordpress.org (wp-plugin/ or wpackagist-plugin/ packages).
	WPOrgPlugins []string
	// Revision is the checkout's commit; Local its composer install's PHP
	// files hashed like the server's (nil, with LocalWhy, when there's none).
	Revision string
	Local    map[string]string
	LocalWhy string
	// Dir is the checkout when it has a composer install (Has).
	Dir string
	// Tracked are the files git tracks at TrackedAt: the checkout's commit
	// (ReadRepo), or the deployed one when the checkout is at another
	// (LoadTracked). What the release ships from the repo itself, whatever
	// the working tree holds.
	Tracked   map[string]bool
	TrackedAt string
	// Sources are the unpatched plugins and mu-plugins it installs from a
	// GitHub repo, by folder ("web/app/plugins/x"): composer.lock's ref of
	// each, for a file the checkout's install doesn't match (AtLock).
	Sources map[string]Source
	// WPOrgZips are the unpatched plugins and mu-plugins it installs from a
	// wordpress.org zip, by folder: composer.lock's dist URL, for a file the
	// checkout's install doesn't match (AtLock).
	WPOrgZips map[string]string
	// Packages are the plugins it installs from a Composer package other
	// than wordpress.org's, by folder: where composer.lock's version is on
	// GitHub (Repo "" when it isn't), for checksums when there's no install.
	Packages map[string]Package
	dir      string // the checkout, install or not
}

// Source is a package's GitHub repo ("owner/name") and composer.lock's ref.
type Source struct{ Repo, Ref string }

// Package is a plugin's Composer package, its GitHub repo and composer.lock's
// ref there, and whether a patch is applied to it on install. Release is the
// release asset ("<tag>/<file>.zip") composer.lock installs it from, when its
// dist is one: a zip its release workflow built, which can leave files out
// that the repo's archive at the ref has (tests, say).
type Package struct {
	Name, Repo, Ref string
	Release         string
	Patched         bool
}

// githubZip matches the GitHub archive URL Packagist gives as a package's
// dist; its groups are "owner/name" and the ref.
var githubZip = regexp.MustCompile(`^https://api\.github\.com/repos/([^/]+/[^/]+)/zipball/([^/?#]+)$`)

// githubRelease matches a release asset as a package's dist; its groups are
// "owner/name" and "<tag>/<file>.zip".
var githubRelease = regexp.MustCompile(`^https://github\.com/([^/]+/[^/]+)/releases/download/([^/?#]+/[^/?#]+\.zip)$`)

// onGitHub is where composer.lock's version of p is on GitHub: its dist
// archive's repo and ref, else its git source's, with the release asset its
// dist is, if one; "" when it's on neither.
func onGitHub(p lockPackage) (repo, ref, release string) {
	if m := githubZip.FindStringSubmatch(p.Dist.URL); m != nil && p.Dist.Type == "zip" {
		return m[1], cmp.Or(p.Dist.Reference, m[2]), ""
	}
	if m := githubRelease.FindStringSubmatch(p.Dist.URL); m != nil && p.Dist.Type == "zip" {
		return m[1], cmp.Or(p.Dist.Reference, p.Source.Reference), m[2]
	}
	if m := githubRepo.FindStringSubmatch(p.Source.URL); m != nil && p.Source.Type == "git" && p.Source.Reference != "" {
		return m[1], p.Source.Reference, ""
	}
	return "", "", ""
}

// fileAtRef is path's content in a GitHub repo at ref (gh, read only).
var fileAtRef = func(repo, ref, path string) ([]byte, error) {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return exec.Command("gh", "api", "-H", "Accept: application/vnd.github.raw+json",
		"repos/"+repo+"/contents/"+strings.Join(segs, "/")+"?ref="+url.QueryEscape(ref)).Output()
}

// AtLock reports whether p, a file of one of the Sources or WPOrgZips, has
// sha256 sum at its package's composer.lock ref or zip. The checkout's install
// can be a copy that was edited by hand (worktrees clone it from the main
// checkout, a formatter run over web/app reformats it, and Composer doesn't
// reinstall a version it already has); the lock is what deploys ship.
func (r *Repo) AtLock(p, sum string) bool {
	if r == nil {
		return false
	}
	for dir, s := range r.Sources {
		rest, ok := strings.CutPrefix(p, dir+"/")
		if !ok {
			continue
		}
		b, err := fileAtRef(s.Repo, s.Ref, rest)
		if err != nil {
			return false
		}
		got := sha256.Sum256(b)
		return hex.EncodeToString(got[:]) == sum
	}
	for dir, u := range r.WPOrgZips {
		rest, ok := strings.CutPrefix(p, dir+"/")
		if !ok {
			continue
		}
		files, err := zipFiles(u)
		return err == nil && files[rest] == sum
	}
	return false
}

// wporgDist matches a wordpress.org plugin zip as a package's dist.
var wporgDist = regexp.MustCompile(`^https://downloads\.wordpress\.org/plugin/[A-Za-z0-9._-]+\.zip$`)

// zipCache keeps zipFiles' answers, one download per zip and run.
var zipCache = struct {
	sync.Mutex
	m map[string]zipResult
}{m: map[string]zipResult{}}

type zipResult struct {
	files map[string]string
	err   error
}

// zipFiles is the sha256 of each file in a wordpress.org plugin zip, by path
// in the plugin's folder (below the zip's top folder, as Composer extracts it).
var zipFiles = func(u string) (map[string]string, error) {
	zipCache.Lock()
	defer zipCache.Unlock()
	if r, ok := zipCache.m[u]; ok {
		return r.files, r.err
	}
	files, err := fetchZip(u)
	zipCache.m[u] = zipResult{files, err}
	return files, err
}

func fetchZip(u string) (map[string]string, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "wp-data-audit")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, f := range zr.File {
		_, rel, ok := strings.Cut(f.Name, "/")
		if !ok || rel == "" || !f.Mode().IsRegular() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, err = io.Copy(h, rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		files[rel] = hex.EncodeToString(h.Sum(nil))
	}
	return files, nil
}

// githubRepo matches a git URL on github.com; its group is "owner/name".
var githubRepo = regexp.MustCompile(`^(?:git@github\.com:|https://github\.com/)([^/]+/[^/]+?)(?:\.git)?/?$`)

// LoadTracked reads the files git tracks at commit rev (one ls-tree), for a
// checkout that isn't at it, else GitHub's tree of that commit (gh, read
// only) when the checkout hasn't fetched it. Neither leaves Tracked nil:
// nothing is fetched into the checkout.
func (r *Repo) LoadTracked(rev string) {
	if r == nil || r.dir == "" || rev == "" {
		return
	}
	var paths []string
	if out, err := exec.Command("git", "-C", r.dir, "ls-tree", "-r", "-z", "--name-only", rev+"^{commit}").Output(); err == nil {
		paths = strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	} else {
		// {owner}/{repo} is the checkout's own, by gh. The first line says
		// whether GitHub cut the tree short; then one path per line.
		cmd := exec.Command("gh", "api", "repos/{owner}/{repo}/git/trees/"+rev+"?recursive=1",
			"--jq", `.truncated, (.tree[] | select(.type == "blob") | .path)`)
		cmd.Dir = r.dir
		out, err := cmd.Output()
		if err != nil {
			return
		}
		lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(lines) == 0 || lines[0] != "false" {
			return
		}
		paths = lines[1:]
	}
	r.Tracked, r.TrackedAt = make(map[string]bool, len(paths)), rev
	for _, p := range paths {
		r.Tracked[p] = true
	}
}

// Has reports whether the checkout's install has a file at path p (from the
// root): a data file it has is the release's own (a plugin's sample CSV).
func (r *Repo) Has(p string) bool {
	if r == nil || r.Dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(r.Dir, filepath.FromSlash(p)))
	return err == nil
}

// Mentions are the names among names that a PHP file of the checkout's
// install quotes ('name' or "name"): a scheduled hook its own code (a plugin,
// a package, the theme) schedules. Uploads, node_modules and .git are skipped.
func (r *Repo) Mentions(names []string) map[string]bool {
	out := map[string]bool{}
	if r == nil || r.Dir == "" || len(names) == 0 {
		return out
	}
	filepath.WalkDir(r.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "uploads", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".php") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, n := range names {
			if !out[n] && (bytes.Contains(b, []byte("'"+n+"'")) || bytes.Contains(b, []byte(`"`+n+`"`))) {
				out[n] = true
			}
		}
		if len(out) == len(names) {
			return filepath.SkipAll
		}
		return nil
	})
	return out
}

// publicUpload reports whether rest, a path below uploads, is one of the
// repo's PublicUploads files or in one of its folders.
func (r *Repo) publicUpload(rest string) bool {
	return r != nil && slices.ContainsFunc(r.PublicUploads, func(d string) bool {
		d = strings.Trim(d, "/")
		return d != "" && (rest == d || strings.HasPrefix(rest, d+"/"))
	})
}

// loginCountry reports whether the repo lets account id log in from cc.
func (r *Repo) loginCountry(id int, cc string) bool {
	return r != nil && slices.Contains(r.LoginCountries[strconv.Itoa(id)], cc)
}

// necessaryCookie reports whether the repo's necessary_cookies list the
// cookie name: exactly, or by a prefix ending in *.
func (r *Repo) necessaryCookie(name string) bool {
	if r == nil {
		return false
	}
	for p := range r.NecessaryCookies {
		if pre, ok := strings.CutSuffix(p, "*"); p == name || ok && pre != "" && strings.HasPrefix(name, pre) {
			return true
		}
	}
	return false
}

// Comparable reports whether the release can be compared with the local
// install: there is one, at the deployed commit or at one that installs the
// same files.
func (r *Repo) Comparable(deployed string) bool {
	return r != nil && r.Dir != "" &&
		(deployed == "" || strings.HasPrefix(r.Revision, deployed) || SameFiles(r.Dir, deployed))
}

// HashInstall hashes the composer install's PHP files like the server's, for
// the release comparison (Local). It's the slow part of reading a checkout,
// so it's separate: a run hashes while the site's scripts run, and one that
// skips the file checks doesn't hash at all.
func (r *Repo) HashInstall() {
	if r == nil || r.Dir == "" {
		return
	}
	var err error
	if r.Local, err = hashTree(r.Dir); err != nil {
		r.Local, r.LocalWhy = nil, "hashing the checkout: "+err.Error()
	}
}

// ReadRepo reads a Bedrock checkout: what it deploys (Composer packages by
// their installer path, plus what git tracks under web/app) and its
// SettingsFile. The checkout should be at the deployed commit: a branch that
// adds or drops a plugin shows up as a flag. Local stays nil until
// HashInstall.
func ReadRepo(dir string) (*Repo, error) {
	exp := &Repo{Plugins: map[string]bool{}, MuPlugins: map[string]bool{}, Dropins: map[string]bool{}, PatchedPlugins: map[string]bool{}, Packages: map[string]Package{}, dir: dir}

	var cj struct {
		Extra struct {
			InstallerPaths map[string][]string        `json:"installer-paths"`
			DropinPaths    map[string][]string        `json:"dropin-paths"`
			Patches        map[string]json.RawMessage `json:"patches"`
			PatchesFile    string                     `json:"patches-file"`
		} `json:"extra"`
	}
	if err := readJSON(filepath.Join(dir, "composer.json"), &cj); err != nil {
		return nil, err
	}
	var settings struct {
		PublicRoles      map[string][]string `json:"public_roles"`
		ClientDomains    []string            `json:"client_domains"`
		PublicUploads    []string            `json:"public_uploads"`
		InactivePlugins  []string            `json:"inactive_plugins"`
		LoginCountries   map[string][]string `json:"login_countries"`
		NecessaryCookies map[string]string   `json:"necessary_cookies"`
		NetworkSites     bool                `json:"client_manages_network_sites"`
		Tags             map[string][]string `json:"tags"`
	}
	if err := readJSON(filepath.Join(dir, SettingsFile), &settings); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	exp.PublicRoles = settings.PublicRoles
	exp.ClientDomains = settings.ClientDomains
	exp.PublicUploads = settings.PublicUploads
	exp.InactivePlugins = settings.InactivePlugins
	exp.LoginCountries = settings.LoginCountries
	exp.NecessaryCookies = settings.NecessaryCookies
	exp.ClientManagesNetworkSites = settings.NetworkSites
	exp.Tags = settings.Tags
	var lock struct {
		Packages    []lockPackage `json:"packages"`
		PackagesDev []lockPackage `json:"packages-dev"`
	}
	if err := readJSON(filepath.Join(dir, "composer.lock"), &lock); err != nil {
		return nil, err
	}

	where := map[string]map[string]bool{"plugins": exp.Plugins, "mu-plugins": exp.MuPlugins}
	types := map[string]string{}
	sources := map[string]Source{} // by package name, until the patched ones are known
	zips := map[string]string{}
	folders := map[string]string{}
	for _, p := range lock.Packages { // packages-dev aren't installed on production
		types[p.Name] = p.Type
		vendor, slug, _ := strings.Cut(p.Name, "/")
		wporg := vendor == "wp-plugin" || vendor == "wpackagist-plugin"
		if p.Type == "wordpress-plugin" && wporg {
			exp.WPOrgPlugins = append(exp.WPOrgPlugins, slug)
		}
		sub, fixedName := installDir(p, cj.Extra.InstallerPaths)
		if set := where[sub]; set != nil {
			name := cmp.Or(fixedName, p.Extra.InstallerName, base(p.Name))
			set[name] = true
			if sub == "plugins" && !wporg {
				repo, ref, release := onGitHub(p)
				exp.Packages[name] = Package{Name: p.Name, Repo: repo, Ref: ref, Release: release}
			}
			if m := githubRepo.FindStringSubmatch(p.Source.URL); m != nil && p.Source.Type == "git" && p.Source.Reference != "" {
				sources[p.Name] = Source{Repo: m[1], Ref: p.Source.Reference}
				folders[p.Name] = ContentDir + "/" + sub + "/" + name
			}
			if wporg && p.Dist.Type == "zip" && wporgDist.MatchString(p.Dist.URL) {
				zips[p.Name] = p.Dist.URL
				folders[p.Name] = ContentDir + "/" + sub + "/" + name
			}
		}
	}

	// koodimonni/composer-dropin-installer copies single files from a package:
	// "web/app/mu-plugins": ["package:vendor/name:path/file.php"].
	for dir, rules := range cj.Extra.DropinPaths {
		sub := contentSub(strings.TrimSuffix(dir, "/") + "/")
		set := where[sub]
		if strings.TrimSuffix(dir, "/") == ContentDir {
			set = exp.Dropins
		}
		for _, r := range rules {
			if rest, ok := strings.CutPrefix(r, "package:"); ok && set != nil {
				if _, file, ok := strings.Cut(rest, ":"); ok {
					set[filepath.Base(file)] = true
				}
			}
		}
	}

	patched := map[string]bool{}
	for name := range cj.Extra.Patches {
		patched[name] = true
	}
	for _, f := range []string{cj.Extra.PatchesFile, "patches.json"} {
		if f == "" {
			continue
		}
		var pj struct {
			Patches map[string]json.RawMessage `json:"patches"`
		}
		if err := readJSON(filepath.Join(dir, f), &pj); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for name := range pj.Patches {
			patched[name] = true
		}
	}
	for name := range patched {
		switch {
		case strings.HasPrefix(name, "roots/wordpress"), name == "johnpbloch/wordpress-core":
			exp.PatchedCore = true
		case types[name] == "wordpress-plugin":
			exp.PatchedPlugins[base(name)] = true
		}
	}
	for folder, p := range exp.Packages {
		p.Patched = patched[p.Name]
		exp.Packages[folder] = p
	}
	exp.Sources = map[string]Source{}
	for name, s := range sources {
		if !patched[name] { // the ref doesn't have the patch the install does
			exp.Sources[folders[name]] = s
		}
	}
	exp.WPOrgZips = map[string]string{}
	for name, u := range zips {
		if !patched[name] {
			exp.WPOrgZips[folders[name]] = u
		}
	}

	if rev, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output(); err == nil {
		exp.Revision = strings.TrimSpace(string(rev))
	}
	// What the checkout's own commit tracks, for a checkout with no install;
	// a run at another commit than production's reloads it at that one.
	exp.LoadTracked(exp.Revision)
	if _, err := os.Stat(filepath.Join(dir, "vendor", "composer", "installed.json")); err != nil {
		exp.LocalWhy = "the checkout has no composer install"
	} else {
		exp.Dir, exp.LocalWhy = dir, "the checkout's install wasn't hashed"
	}

	out, err := exec.Command("git", "-C", dir, "ls-files", "-z", "--", ContentDir).Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	for _, p := range strings.Split(string(out), "\x00") {
		rest, ok := strings.CutPrefix(p, ContentDir+"/")
		if !ok {
			continue
		}
		parts := strings.SplitN(rest, "/", 3)
		switch {
		case len(parts) == 1 && strings.HasSuffix(parts[0], ".php"):
			exp.Dropins[parts[0]] = true
		case len(parts) >= 2 && where[parts[0]] != nil:
			where[parts[0]][parts[1]] = true
		}
	}
	return exp, nil
}

// SameFiles reports whether the checkout at dir would install the same PHP
// files as commit rev: nothing between them touched Composer's files, the
// patches or web/. Then a production a few commits behind (README or
// workflow changes since its deploy) is still compared.
func SameFiles(dir, rev string) bool {
	if rev == "" {
		return false
	}
	cmd := exec.Command("git", "-C", dir, "diff", "--quiet", rev, "HEAD", "--",
		"composer.json", "composer.lock", "patches.json", "patches", "web")
	return cmd.Run() == nil // exit 1: changes; other errors (rev not fetched): unknown
}

// phpFile is what the hasher hashes: the same rule as hasher.sh's find.
var phpFile = regexp.MustCompile(`(?i)\.(php\d?|phtml|phar|pht|phps|inc)$`)

// hashTree hashes a composer install's PHP files the way hasher.sh does on
// the server: core, vendor and the content dir, not uploads or Composer's
// generated autoloaders, symlinked folders not followed. The walk feeds a few
// workers that stream each file through the hash with a buffer of their own,
// so no file is ever read whole into memory.
func hashTree(dir string) (map[string]string, error) {
	paths := make(chan string, 256)
	var walkErr error
	go func() {
		defer close(paths)
		for _, root := range []string{ContentDir, "vendor", "web/wp"} {
			walkErr = filepath.WalkDir(filepath.Join(dir, root), func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					if errors.Is(err, fs.ErrNotExist) {
						return nil
					}
					return err
				}
				rel, _ := filepath.Rel(dir, p)
				rel = filepath.ToSlash(rel)
				if d.IsDir() && (rel == ContentDir+"/uploads" || rel == "vendor/composer") {
					return filepath.SkipDir
				}
				if d.Type().IsRegular() && phpFile.MatchString(d.Name()) {
					paths <- rel
				}
				return nil
			})
			if walkErr != nil {
				return
			}
		}
	}()

	files := map[string]string{}
	var mu sync.Mutex
	var hashErr error
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8) {
		wg.Go(func() {
			buf := make([]byte, 64<<10)
			h := sha256.New()
			for rel := range paths {
				sum, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)), h, buf)
				if rel == "vendor/autoload.php" {
					sum, err = hashAutoload(filepath.Join(dir, "vendor", "autoload.php"))
				}
				mu.Lock()
				if err != nil && hashErr == nil {
					hashErr = err
				}
				files[rel] = sum
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if err := cmp.Or(walkErr, hashErr); err != nil {
		return nil, err
	}
	return files, nil
}

// autoloadSuffix is Composer's per-install class suffix in vendor/autoload.php,
// masked before hashing as hasher.sh's sed does.
var autoloadSuffix = regexp.MustCompile(`ComposerAutoloaderInit[0-9a-f]+`)

// hashAutoload is vendor/autoload.php's sha256 with its suffix masked.
func hashAutoload(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(autoloadSuffix.ReplaceAll(b, []byte("ComposerAutoloaderInitX")))
	return hex.EncodeToString(sum[:]), nil
}

// hashFile is a file's sha256 in hex, h and buf reused between files.
func hashFile(path string, h hash.Hash, buf []byte) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h.Reset()
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(buf[:0])), nil
}

type lockPackage struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Source struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"source"`
	Dist struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"dist"`
	Extra struct {
		InstallerName string `json:"installer-name"` // composer/installers' folder-name override
	} `json:"extra"`
}

// installDir is "plugins" or "mu-plugins" for a package that installs there.
// A path naming the package wins over one matching its type, as composer
// projects list single packages to move them out of their type's folder.
func installDir(p lockPackage, paths map[string][]string) (string, string) {
	byType := ""
	for path, rules := range paths {
		for _, r := range rules {
			if r == p.Name {
				return contentSubAndName(path)
			}
			if r == "type:"+p.Type && byType == "" {
				byType, _ = contentSubAndName(path)
			}
		}
	}
	return byType, ""
}

func contentSub(path string) string {
	sub, _ := contentSubAndName(path)
	return sub
}

func contentSubAndName(path string) (string, string) {
	rest, ok := strings.CutPrefix(path, ContentDir+"/")
	if !ok {
		return "", ""
	}
	sub, after, _ := strings.Cut(rest, "/")
	after = strings.Trim(after, "/")
	if after != "" && !strings.Contains(after, "{") && !strings.Contains(after, "/") {
		return sub, after
	}
	return sub, ""
}

func base(name string) string {
	_, b, _ := strings.Cut(name, "/")
	return b
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
