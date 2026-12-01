package audit

import (
	"fmt"
	"strings"
	"time"
)

// RetentionAfter is how old kept personal data may get before a site without
// a retention setting is flagged.
const RetentionAfter = 2 * 365 * 24 * time.Hour

// StateLifespanMin is the shortest Gravity Forms state token lifespan that
// outlives any page cache: a year and a day.
const StateLifespanMin = 366 * 24 * time.Hour

// retention: forms and shops keeping personal data past RetentionAfter with
// no setting that ends it. One flag per site's forms, its ID covering them,
// so accepting holds until another form starts keeping old entries.
func (c *checker) retention() {
	r := c.in.Facts.Site.Retention
	old := func(s string) (time.Time, bool) {
		t, err := time.Parse("2006-01-02 15:04:05", s)
		return t, err == nil && c.now().Sub(t) > RetentionAfter
	}
	type site struct {
		ids, list []string
		entries   int
		oldest    time.Time
	}
	sites := map[int]*site{}
	var blogs []int
	for _, f := range r.Forms {
		t, isOld := old(f.Oldest)
		if f.Entries == 0 || !isOld || (f.Policy != "retain" && f.Days > 0) {
			continue
		}
		s := sites[f.Blog]
		if s == nil {
			s = &site{oldest: t}
			sites[f.Blog] = s
			blogs = append(blogs, f.Blog)
		}
		s.ids = append(s.ids, fmt.Sprint(f.FormID))
		s.list = append(s.list, fmt.Sprintf("form %d %q: %d entries since %s", f.FormID, f.Title, f.Entries, t.Format("2006-01-02")))
		s.entries += f.Entries
		if t.Before(s.oldest) {
			s.oldest = t
		}
	}
	for _, b := range blogs {
		s := sites[b]
		c.flag(Flag{ID: fmt.Sprintf("retention:forms:%d:%s", b, short(s.ids...)), Severity: Review, Kind: KindRetention,
			Message: fmt.Sprintf("%d forms keep every entry (%d in all, the oldest from %s): set a retention period (form settings → Personal Data) or delete old entries",
				len(s.ids), s.entries, s.oldest.Format("2006-01-02")),
			Untrusted: fmt.Sprintf("blog %d: %s", b, strings.Join(s.list, "; "))})
	}
	// Entries kept in the trash, one flag per site: Gravity Forms never
	// empties it. A form set to trash keeps every entry there; on any other
	// setting, a trash past RetentionAfter is entries trashed by hand.
	type bin struct {
		ids, list []string
		entries   int
		oldest    time.Time
	}
	bins := map[int]*bin{}
	var binBlogs []int
	for _, f := range r.Forms {
		t, isOld := old(f.TrashedOldest)
		if f.Trashed == 0 || f.Policy != "trash" && !isOld {
			continue
		}
		s := bins[f.Blog]
		if s == nil {
			s = &bin{oldest: t}
			bins[f.Blog] = s
			binBlogs = append(binBlogs, f.Blog)
		}
		s.ids = append(s.ids, fmt.Sprint(f.FormID))
		s.list = append(s.list, fmt.Sprintf("form %d %q (%s): %d in the trash since %s", f.FormID, f.Title, f.Policy, f.Trashed, t.Format("2006-01-02")))
		s.entries += f.Trashed
		if t.Before(s.oldest) {
			s.oldest = t
		}
	}
	for _, b := range binBlogs {
		s := bins[b]
		c.flag(Flag{ID: fmt.Sprintf("retention:trash:%d:%s", b, short(s.ids...)), Severity: Review, Kind: KindRetention,
			Message: fmt.Sprintf("%d forms keep entries in the trash, which Gravity Forms never empties (%d in all, the oldest from %s): set their retention to delete (form settings → Personal Data), which removes trashed entries too, or empty the trash",
				len(s.ids), s.entries, s.oldest.Format("2006-01-02")),
			Untrusted: fmt.Sprintf("blog %d: %s", b, strings.Join(s.list, "; "))})
	}
	// Forms throwing away what their honeypot catches, one flag per site.
	hp := map[int][]FormHoneypot{}
	var hpBlogs []int
	for _, f := range r.Honeypot {
		if hp[f.Blog] == nil {
			hpBlogs = append(hpBlogs, f.Blog)
		}
		hp[f.Blog] = append(hp[f.Blog], f)
	}
	for _, b := range hpBlogs {
		var ids, list []string
		for _, f := range hp[b] {
			ids = append(ids, fmt.Sprint(f.FormID))
			list = append(list, fmt.Sprintf("form %d %q", f.FormID, f.Title))
		}
		c.flag(Flag{ID: fmt.Sprintf("retention:honeypot:%d:%s", b, short(ids...)), Severity: Review, Kind: KindRetention,
			Message:   fmt.Sprintf("%d forms throw away what their honeypot catches, so a real person it catches (a stale page failing state validation) is lost unseen: set Form Settings → Spam to keep them as spam", len(ids)),
			Untrusted: fmt.Sprintf("blog %d: %s", b, strings.Join(list, "; "))})
	}
	// A state token shorter than StateLifespanMin, one flag per site: a
	// cached page older than it has every submission rejected.
	var brief []string
	least := 0
	for _, s := range r.StateLifespan {
		if s.Seconds < int(StateLifespanMin.Seconds()) {
			brief = append(brief, fmt.Sprint(s.Blog))
			if least == 0 || s.Seconds < least {
				least = s.Seconds
			}
		}
	}
	if len(brief) > 0 {
		c.flag(Flag{ID: "retention:state-lifespan", Severity: Review, Kind: KindRetention,
			Message:   fmt.Sprintf("Gravity Forms' state token lasts %d h, so every submission from a page cached longer is rejected: set gform_state_lifespan to 366 days in a mu-plugin (a theme's filter doesn't count here)", least/3600),
			Untrusted: "blogs " + strings.Join(brief, ", ")})
	}
	// Upload files no entry references, one flag per site: the entries were
	// deleted but Gravity Forms left their files, so personal data outlives
	// the retention the form promises. A form's tmp/ files are another flag:
	// uploads of submissions never finished, over 30 days old, which Gravity
	// Forms deletes only when that form is next submitted.
	type orphanKey struct {
		blog int
		tmp  bool
	}
	orphans := map[orphanKey][]OrphanUploads{}
	var orphanKeys []orphanKey
	for _, o := range r.OrphanUploads {
		k := orphanKey{o.Blog, o.Tmp}
		if orphans[k] == nil {
			orphanKeys = append(orphanKeys, k)
		}
		orphans[k] = append(orphans[k], o)
	}
	for _, k := range orphanKeys {
		var ids, list []string
		files, bytes, oldest := 0, int64(0), ""
		for _, o := range orphans[k] {
			ids = append(ids, fmt.Sprint(o.FormID))
			list = append(list, fmt.Sprintf("form %d: %d files since %s", o.FormID, o.Files, o.Oldest))
			files += o.Files
			bytes += o.Bytes
			if oldest == "" || o.Oldest < oldest {
				oldest = o.Oldest
			}
		}
		id, msg := "retention:orphan-uploads:%d:%s", "%d Gravity Forms upload files belong to no entry (%.0f MB, the oldest from %s), so they outlived their entries: delete them, and check the upload host flag if there is one"
		if k.tmp {
			id, msg = "retention:abandoned-uploads:%d:%s", "%d Gravity Forms uploads of submissions never finished sit in a form's tmp/ folder (%.0f MB, the oldest from %s): Gravity Forms deletes them only when that form is next submitted, and nobody has since; delete them"
		}
		c.flag(Flag{ID: fmt.Sprintf(id, k.blog, short(ids...)), Severity: Review, Kind: KindRetention,
			Message:   fmt.Sprintf(msg, files, float64(bytes)/1048576, oldest),
			Untrusted: fmt.Sprintf("blog %d: %s", k.blog, strings.Join(list, "; "))})
	}
	for _, t := range r.TmpPending {
		c.info("%d Gravity Forms uploads of unfinished submissions (blog %d, a form's tmp/ folder) are under 30 days old: Gravity Forms deletes them on that form's next submission, so not flagged", t.Files, t.Blog)
	}
	// Upload links on another host than the uploads URL, one flag per site
	// and host: Gravity Forms won't delete those files with their entry.
	for _, h := range r.UploadHosts {
		c.flag(Flag{ID: fmt.Sprintf("retention:upload-host:%d:%s", h.Blog, idPart(h.Host)), Severity: Review, Kind: KindRetention,
			Message:   fmt.Sprintf("%d Gravity Forms upload links use another host than the uploads URL, so Gravity Forms won't delete those files when it deletes the entry: serve the site on one host (redirect the other) and rewrite the stored links", h.Links),
			Untrusted: fmt.Sprintf("blog %d: links on %s, uploads on %s", h.Blog, h.Host, h.UploadHost)})
	}
	for _, b := range r.CleanTalkDeletes {
		c.flag(Flag{ID: fmt.Sprintf("retention:cleantalk:%d", b), Severity: Review, Kind: KindRetention,
			Message:   "CleanTalk deletes the Gravity Forms entries it judges spam, so a real person it catches is lost unseen: turn on its setting to save Gravity Forms spam",
			Untrusted: fmt.Sprintf("blog %d", b)})
	}
	for _, w := range r.Woo {
		t, isOld := old(w.Oldest)
		if w.Orders == 0 || !isOld || w.Settings["anonymize_completed_orders"] != "" {
			continue
		}
		var off []string
		for _, k := range []string{"anonymize_completed_orders", "delete_inactive_accounts"} {
			if w.Settings[k] == "" {
				off = append(off, strings.ReplaceAll(k, "_", " "))
			}
		}
		c.flag(Flag{ID: fmt.Sprintf("retention:woo:%d", w.Blog), Severity: Review, Kind: KindRetention,
			Message: fmt.Sprintf("orders keep customers' personal data indefinitely: %d orders, the oldest from %s, and %s are off (WooCommerce → Settings → Accounts & Privacy); anonymising keeps the order for the 6-year bookkeeping period, without the person",
				w.Orders, t.Format("2006-01-02"), strings.Join(off, " and ")),
			Untrusted: fmt.Sprintf("blog %d", w.Blog)})
	}
}
