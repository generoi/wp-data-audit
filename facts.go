package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Facts is everything one audit observed, from its sources. A nil part
// didn't run: its checks are reported as not judged.
type Facts struct {
	At     time.Time
	Site   *SiteFacts   // the collector: the database through the site's wp-cli
	Files  *FileFacts   // the hasher: the release's files, by the server's own tools
	Web    *WebFacts    // the HTTP probes, from outside
	Access *AccessFacts // who can reach the site outside WordPress
	// WPOrg is wordpress.org's word on the repo's wordpress.org plugins, by
	// slug; nil when it wasn't asked.
	WPOrg map[string]WPOrgPlugin
	// Packages are the GitHub archives of the repo's Packages at composer.lock's
	// refs, by plugin folder; nil when they weren't fetched.
	Packages map[string]PackageFiles
}

// PackageFiles is a package's archive as Composer installs it: its files
// (path in the package → sha256), or Err when it couldn't be fetched.
type PackageFiles struct {
	Files map[string]string `json:"files,omitempty"`
	Err   string            `json:"err,omitempty"`
}

// WPOrgPlugin is what wordpress.org says about a plugin: closed (with why
// and when), or its last release's date. Err when it couldn't be asked.
type WPOrgPlugin struct {
	Closed      bool   `json:"closed,omitempty"`
	Reason      string `json:"reason,omitempty"`
	ClosedDate  string `json:"closed_date,omitempty"`
	LastUpdated string `json:"last_updated,omitempty"` // "2006-01-02"
	Err         string `json:"err,omitempty"`
}

// AccessFacts is who can reach the site's code or server outside
// WordPress. A nil part wasn't asked (the CLI has no Kinsta key); Errors
// say what was asked and failed.
type AccessFacts struct {
	GitHub *GitHubAccess
	Kinsta *KinstaAccess
	Errors []string
}

// GitHubAccess is the repo's outside collaborators (not members of its
// organisation) and its deploy keys.
type GitHubAccess struct {
	Outside []Collaborator
	Keys    []DeployKey
}

type Collaborator struct {
	Login      string
	Permission string // admin, maintain, push, triage, pull
}

type DeployKey struct {
	ID       int64
	Title    string
	ReadOnly bool
	Created  string
	LastUsed string
}

// KinstaAccess is the Kinsta company's users who reach this site (company
// roles reach every site) and the extra SFTP accounts of its environments.
type KinstaAccess struct {
	Users []KinstaUser
	SFTP  []SFTPAccount
}

type KinstaUser struct {
	Email string
	Role  string // company-admin, company-developer, site-admin, ...
	Scope string // company or site
}

type SFTPAccount struct {
	Env        string // live, staging
	Username   string
	Root       string
	Active     bool
	Permission string // read or write
}

// SiteFacts is what the collector printed.
type SiteFacts struct {
	Version          int                 `json:"version"`
	Home             string              `json:"home"`
	WPVersion        string              `json:"wp_version"`
	WooCommerce      bool                `json:"woocommerce"`
	Multisite        bool                `json:"multisite"`
	Options          map[string]string   `json:"options"` // siteurl, home, admin_email, blog-tagged ("2:home")
	Registration     Registration        `json:"registration"`
	RoleCounts       map[string]int      `json:"role_counts"`
	PublicRoleCaps   map[string][]string `json:"public_role_caps"` // what each public role (blog-tagged) grants
	Users            []User              `json:"users"`
	WooKeys          []WooKey            `json:"woo_keys"`
	Content          []Match             `json:"content"`
	ContentTruncated bool                `json:"content_truncated"`
	Checksums        Checksums           `json:"checksums"`
	Retention        RetentionFacts      `json:"retention"`
	InstalledPlugins []string            `json:"installed_plugins"` // the plugin folder's entries: folders and single-file plugins
	ActivePlugins    map[string][]string `json:"active_plugins"`    // blog id (or "network") → plugin files ("akismet/akismet.php")
	Cron             map[string][]string `json:"cron"`              // blog id → scheduled hook names
	CronCore         map[string][]string `json:"cron_core"`         // blog id → those a core function handles
	CronHost         map[string][]string `json:"cron_host"`         // blog id → those a host-managed plugin handles (e.g. /usr/share/kinsta_wp_plugins/)
	Sensitive        map[string]string   `json:"sensitive"`         // option (blog-tagged) → its value's hash
	// LinkedUploads are the files below uploads that published posts and their
	// fields link to (every blog's), as paths below uploads: linked on purpose.
	LinkedUploads []string `json:"linked_uploads"`
	// MediaFiles are the documents below uploads that are media library
	// attachments (every blog's _wp_attached_file, as paths below uploads):
	// uploaded on purpose, wherever the site keeps its uploads.
	MediaFiles []string           `json:"media_files"`
	Timings    map[string]float64 `json:"timings"` // seconds per collector section
	PeakMB     float64            `json:"peak_mb"` // the PHP process's peak memory, WordPress included
	Errors     []string           `json:"errors"`

	linkedSet, mediaSet map[string]bool
}

// media is MediaFiles as a set; none for nil s.
func (s *SiteFacts) media() map[string]bool {
	if s == nil {
		return nil
	}
	if s.mediaSet == nil {
		s.mediaSet = map[string]bool{}
		for _, p := range s.MediaFiles {
			s.mediaSet[path.Clean(p)] = true
		}
	}
	return s.mediaSet
}

// linked is LinkedUploads as a set.
func (s *SiteFacts) linked() map[string]bool {
	if s.linkedSet == nil {
		s.linkedSet = map[string]bool{}
		for _, p := range s.LinkedUploads {
			s.linkedSet[path.Clean(p)] = true
		}
	}
	return s.linkedSet
}

type Registration struct {
	Open     bool     `json:"users_can_register"`
	Role     string   `json:"default_role"`
	RoleCaps []string `json:"default_role_caps"`
}

// User is a user holding a role outside the site's public roles, a
// capability outside their roles, or an application password. On a multisite,
// roles and capabilities from sites other than the main one are prefixed
// "<blog id>:"; network admins have the role super_admin. Privileged is set
// when any role isn't public.
type User struct {
	ID           int           `json:"id"`
	Login        string        `json:"login"`
	Email        string        `json:"email"`
	Registered   string        `json:"registered"`
	Roles        []string      `json:"roles"`
	Privileged   bool          `json:"privileged"`
	ExtraCaps    []string      `json:"extra_caps"`
	Sessions     []Session     `json:"sessions"`
	AppPasswords []AppPassword `json:"app_passwords"`
	LastActive   int64         `json:"last_active"` // WooCommerce's or a plugin's last-activity meta
	Hash         string        `json:"hash"`        // the password hash's scheme: wp-bcrypt, phpass, md5, bcrypt, other
}

type Session struct {
	IP         string `json:"ip"`
	UA         string `json:"ua"`
	Login      int64  `json:"login"`
	Expiration int64  `json:"expiration"`
}

type AppPassword struct {
	UUID     string `json:"uuid"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
	LastIP   string `json:"last_ip"`
}

type WooKey struct {
	Blog         int    `json:"blog"`
	ID           int    `json:"key_id"`
	UserID       int    `json:"user_id"`
	Description  string `json:"description"`
	Permissions  string `json:"permissions"`
	TruncatedKey string `json:"truncated_key"`
	LastAccess   string `json:"last_access"`
}

// Match is one suspicious value found in content: Hash identifies kind and
// value, so the same script or iframe host is one flag wherever it appears.
// Count is how often it appears, At the first few places.
type Match struct {
	Kind    string     `json:"kind"`
	Hash    string     `json:"hash"`
	Snippet string     `json:"snippet"`
	Encoded bool       `json:"encoded"` // hidden in base64: obfuscation
	Escaped bool       `json:"escaped"` // HTML entities or URL encoding, as editors store markup
	Count   int        `json:"count"`
	At      []Location `json:"at"`
}

type Location struct {
	Blog  int    `json:"blog"`
	Table string `json:"table"`
	ID    int64  `json:"id"`
	Field string `json:"field"`
	Key   string `json:"key"`
}

// Checksums are wordpress.org's, fetched only when the release can't be
// compared with a local install (Skipped otherwise).
type Checksums struct {
	Core           []string         `json:"core"`
	Plugins        []PluginChecksum `json:"plugins"`
	PluginsSkipped int              `json:"plugins_skipped"`
	Skipped        bool             `json:"skipped"`
}

type PluginChecksum struct {
	Plugin  string `json:"plugin"`
	File    string `json:"file"`
	Message string `json:"message"`
}

// RetentionFacts is how long personal data is kept: counts, dates and settings.
type RetentionFacts struct {
	Forms    []FormRetention `json:"forms"`
	Woo      []WooRetention  `json:"woo"`
	Honeypot []FormHoneypot  `json:"honeypot"`
	// CleanTalkDeletes are the blogs where CleanTalk deletes the Gravity
	// Forms entries it judges spam (its "save spam" setting off).
	CleanTalkDeletes []int `json:"cleantalk_deletes"`
	// StateLifespan is, per blog with Gravity Forms active, how long its
	// state token stays valid as mu-plugins set it (gform_state_lifespan).
	StateLifespan []StateLifespan `json:"state_lifespan"`
	// OrphanUploads are, per form, Gravity Forms upload files no entry
	// references; UploadHosts the entries' upload links on another host than
	// the uploads URL, whose files Gravity Forms won't delete with the entry.
	OrphanUploads []OrphanUploads `json:"orphan_uploads"`
	UploadHosts   []UploadHost    `json:"upload_hosts"`
	// TmpPending are, per blog, the uploads of unfinished submissions in the
	// forms' tmp/ folders under 30 days old, which Gravity Forms deletes on
	// the form's next submission.
	TmpPending []TmpPending `json:"tmp_pending"`
}

// OrphanUploads is one form's upload files that no entry references; Tmp,
// its tmp/ files over 30 days old: uploads of submissions never finished, on
// a form nobody has submitted since.
type OrphanUploads struct {
	Blog   int    `json:"blog"`
	FormID int    `json:"form_id"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`
	Oldest string `json:"oldest"`
	Tmp    bool   `json:"tmp,omitempty"`
}

// TmpPending is one blog's count of recent unfinished-submission uploads.
type TmpPending struct {
	Blog  int `json:"blog"`
	Files int `json:"files"`
}

// UploadHost is a host other than the uploads URL's that entries' upload
// links use, and how many links.
type UploadHost struct {
	Blog       int    `json:"blog"`
	Host       string `json:"host"`
	Links      int    `json:"links"`
	UploadHost string `json:"upload_host"`
}

// StateLifespan is one blog's Gravity Forms state token lifespan.
type StateLifespan struct {
	Blog    int `json:"blog"`
	Seconds int `json:"seconds"`
}

// FormHoneypot is an active Gravity Forms form whose honeypot throws caught
// submissions away (Spam → "Do not create an entry") instead of keeping them
// as spam.
type FormHoneypot struct {
	Blog   int    `json:"blog"`
	FormID int    `json:"form_id"`
	Title  string `json:"title"`
}

// FormRetention is one Gravity Forms form: Policy is its Personal Data
// setting (retain, trash, delete), Days how long before trash or delete.
// Entries and Oldest are its active entries, Trashed and TrashedOldest the
// ones in its trash, which Gravity Forms never empties.
type FormRetention struct {
	Blog          int    `json:"blog"`
	FormID        int    `json:"form_id"`
	Title         string `json:"title"`
	Entries       int    `json:"entries"`
	Oldest        string `json:"oldest"`
	Trashed       int    `json:"trashed"`
	TrashedOldest string `json:"trashed_oldest"`
	Policy        string `json:"policy"`
	Days          int    `json:"days"`
}

// WooRetention is one shop: Settings are WooCommerce's Accounts & Privacy
// retention options ("6 months", "" when off).
type WooRetention struct {
	Blog     int               `json:"blog"`
	Orders   int               `json:"orders"`
	Oldest   string            `json:"oldest"`
	Settings map[string]string `json:"settings"`
}

// FileFacts is the hasher's output: every PHP file of the release and under
// uploads, path (from the root) → sha256; Silence are the uploads files that
// are empty or a "Silence is golden" guard; Data the files by name a web
// server shouldn't hand out (dumps, logs, exports), never their content.
type FileFacts struct {
	Revision string            // the deployed commit: the caller's, else Deployer's REVISION
	Content  string            // web/app (Bedrock) or wp-content
	Files    map[string]string // path → sha256
	Silence  map[string]bool
	// Shapes: built asset manifests (*.asset.php) → whether the hasher found
	// them pure data; nil from an older hasher.
	Shapes  map[string]bool
	Data    []DataFile
	Errors  []string
	Timings map[string]float64 // seconds per hasher section
}

// DataFile is one DATA line: only what find knows.
type DataFile struct {
	Path  string
	Size  int64
	Mtime int64
}

// Bedrock reports whether the release is a Bedrock one (docroot web/).
func (f *FileFacts) Bedrock() bool { return f.Content == "web/app" }

// WebFacts is what the site's public URLs answered.
type WebFacts struct {
	Base     string             `json:"base"`     // the docroot's URL; "" when none was known, so nothing was asked
	Files    map[string]Answer  `json:"files"`    // a candidate's path → its URL's answer
	Listings map[string]Listing `json:"listings"` // a candidate's folder → whether it's listed
	Sites    []PublicSite       `json:"sites"`
	// UploadsPHP is the answer for a .php under uploads that doesn't exist,
	// asked when PHP files are there: 403 means the server refuses to run PHP
	// in uploads. Nil when not asked.
	UploadsPHP *Answer `json:"uploads_php,omitempty"`
}

// Answer is a URL's HTTP status (0 with Err when the request failed) and
// Content-Type.
type Answer struct {
	Status int    `json:"status"`
	Type   string `json:"type,omitempty"`
	Err    string `json:"err,omitempty"`
}

// Served reports whether the URL handed out a file (not an HTML page, which
// is a 404 page or a redirect target more often than the file).
func (a Answer) Served() bool {
	return (a.Status == 200 || a.Status == 206) && !strings.HasPrefix(a.Type, "text/html")
}

type Listing struct {
	Listed bool   `json:"listed"`
	Err    string `json:"err,omitempty"`
}

// PublicSite is one home URL's answers. Users are the REST API's user slugs
// (empty when it doesn't list them); AuthorSlug is where ?author=1 redirects;
// Trackers are the trackers its landing page starts before any consent; Tags
// the Google tag IDs it names (GTM-…, G-…), with or without consent;
// Cookies the cookies a fresh browser holds once the landing page has loaded
// and nothing was clicked (BrowserErr when the browser couldn't load it).
type PublicSite struct {
	Home       string    `json:"home"`
	Err        string    `json:"err,omitempty"` // the home page didn't answer
	Users      []string  `json:"users,omitempty"`
	AuthorSlug string    `json:"author_slug,omitempty"`
	XMLRPC     bool      `json:"xmlrpc"`
	Listing    bool      `json:"uploads_listing"`
	Headers    []string  `json:"missing_headers,omitempty"`
	CertExpiry time.Time `json:"cert_expiry,omitzero"`
	Trackers   []string  `json:"trackers_before_consent,omitempty"`
	Tags       []string  `json:"tags"` // nil when the landing page wasn't read, [] when it names none
	Cookies    []Cookie  `json:"cookies_before_consent,omitempty"`
	BrowserErr string    `json:"browser_err,omitempty"`
}

// Cookie is one cookie a browser held: its name and the domain it was set
// for (without the leading dot), the site's own or a third party's.
type Cookie struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

// emptySHA is an empty file's sha256: an empty PHP file under uploads is a
// directory guard, harmless.
const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// maxLine is the longest output line read; a longer one is an error (a
// path is at most 4 KB, the collector's JSON is read as a stream).
const maxLine = 1 << 20

// ParseSite reads the collector's output, ignoring anything printed around
// it (wp-cli's notices, a shell's banner).
func ParseSite(out []byte) (*SiteFacts, error) { return ReadSite(bytes.NewReader(out)) }

// ReadSite reads the collector's output as it arrives: the JSON after
// WPDA-BEGIN is decoded straight from r, never held whole as text.
func ReadSite(r io.Reader) (*SiteFacts, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if err := skipTo(br, "WPDA-BEGIN", "collector"); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(br)
	var s SiteFacts
	if err := dec.Decode(&s); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errors.New("collector output cut short")
		}
		return nil, fmt.Errorf("collector output: %w", err)
	}
	if err := skipTo(bufio.NewReader(io.MultiReader(dec.Buffered(), br)), "WPDA-END", "collector"); err != nil {
		return nil, err
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("collector output version %d, want 1", s.Version)
	}
	return &s, nil
}

// skipTo reads lines up to and including one that is marker (a CR or spaces
// around it allowed), without keeping any: a line longer than the buffer is
// read through, not grown into.
func skipTo(br *bufio.Reader, marker, what string) error {
	start := true
	for {
		line, err := br.ReadSlice('\n')
		if start && string(bytes.TrimSpace(line)) == marker {
			return nil
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			start = false
			continue
		case err != nil:
			return fmt.Errorf("no %s in the %s's output (cut short?)", marker, what)
		}
		start = true
	}
}

// ParseFiles reads the hasher's output (ReadFiles).
func ParseFiles(out []byte) (*FileFacts, error) { return ReadFiles(bytes.NewReader(out)) }

// ReadFiles reads the hasher's output line by line as it arrives: keyword
// lines, sha256sum's, "SILENT <path>" for directory guards (an older hasher's
// SILENCE section too) and "DATA <size> <mtime> <path>".
func ReadFiles(r io.Reader) (*FileFacts, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	begun := false
	for sc.Scan() {
		if sc.Text() == "WPDA-BEGIN" {
			begun = true
			break
		}
	}
	if !begun {
		return nil, scanErr(sc, "no WPDA-BEGIN in the hasher's output")
	}
	f := &FileFacts{Files: map[string]string{}, Silence: map[string]bool{}, Timings: map[string]float64{}}
	version, section, last, ended := 0, "", 0.0, false
	for sc.Scan() {
		line := sc.Text()
		if line == "WPDA-END" {
			ended = true
			break
		}
		key, val, _ := strings.Cut(line, " ")
		switch key {
		case "":
			continue
		case "SILENT":
			f.Silence[strings.TrimPrefix(strings.ReplaceAll(val, "//", "/"), "./")] = true
			continue
		case "SHAPES":
			f.Shapes = map[string]bool{}
			continue
		case "SHAPE": // "SHAPE ok|bad <path>"
			verdict, path, _ := strings.Cut(val, " ")
			if f.Shapes != nil && (verdict == "ok" || verdict == "bad") {
				f.Shapes[strings.TrimPrefix(path, "./")] = verdict == "ok"
			}
			continue
		case "VERSION":
			version, _ = strconv.Atoi(val)
			continue
		case "ERROR":
			f.Errors = append(f.Errors, val)
			continue
		case "REVISION":
			f.Revision = val
			continue
		case "CONTENT":
			f.Content = val
			continue
		case "TIME": // "TIME <section> <when it ended>"
			name, when, _ := strings.Cut(val, " ")
			if t, err := strconv.ParseFloat(when, 64); err == nil {
				if last > 0 {
					f.Timings[name] = t - last
				}
				last = t
			}
			continue
		case "FILES", "SILENCE":
			section = key
			continue
		case "DATA":
			if val == "" {
				section = key
			} else if d, err := dataLine(val); err != nil {
				f.Errors = append(f.Errors, err.Error())
			} else {
				f.Data = append(f.Data, d)
			}
			continue
		}
		sum, path, err := sumLine(line)
		switch {
		case err != nil:
			f.Errors = append(f.Errors, err.Error())
		case section == "SILENCE":
			f.Silence[path] = true
		default:
			f.Files[path] = sum
			if sum == emptySHA && f.Content != "" && strings.HasPrefix(path, f.Content+"/uploads/") {
				f.Silence[path] = true
			}
		}
	}
	if !ended {
		return nil, scanErr(sc, "no WPDA-END in the hasher's output (cut short?)")
	}
	if version != 1 {
		return nil, fmt.Errorf("hasher output version %d, want 1", version)
	}
	return f, nil
}

// scanErr is the scanner's error when it had one (a line over maxLine, a
// failed read), else msg.
func scanErr(sc *bufio.Scanner, msg string) error {
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", msg, err)
	}
	return errors.New(msg)
}

var sumRE = regexp.MustCompile(`^\\?([0-9a-f]{64})  (.+)$`)

// sumLine is one sha256sum line. A name with a backslash or newline is
// escaped, and its line starts with a backslash, so a name can't forge one.
func sumLine(line string) (sum, path string, err error) {
	m := sumRE.FindStringSubmatch(line)
	if m == nil {
		return "", "", fmt.Errorf("hasher: unexpected line %q", firstN(line, 80))
	}
	path = m[2]
	if strings.HasPrefix(line, `\`) {
		path = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\r`, "\r").Replace(path)
	}
	return m[1], strings.ReplaceAll(path, "//", "/"), nil
}

// dataLine is "<size> <mtime> <path>" (mtime with find's fraction).
func dataLine(val string) (DataFile, error) {
	size, rest, _ := strings.Cut(val, " ")
	mt, path, ok := strings.Cut(rest, " ")
	s, err1 := strconv.ParseInt(size, 10, 64)
	m, err2 := strconv.ParseFloat(mt, 64)
	if !ok || err1 != nil || err2 != nil || path == "" {
		return DataFile{}, fmt.Errorf("hasher: unexpected DATA line %q", firstN(val, 80))
	}
	path = strings.TrimPrefix(strings.ReplaceAll(path, "//", "/"), "./")
	return DataFile{Path: path, Size: s, Mtime: int64(m)}, nil
}
