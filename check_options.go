package audit

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// options: a watched option (siteurl, home, admin_email, per site) changed
// since the last full run, flagged until accepted.
func (c *checker) options() {
	prev := c.in.Prev
	if prev == nil {
		return
	}
	cur := c.in.Facts.Site.Options
	keys := slices.Sorted(maps.Keys(cur))
	for k := range prev.Options {
		if _, ok := cur[k]; !ok {
			keys = append(keys, k)
		}
	}
	net := c.clientNetwork()
	managed, upgraded, staffEmail := 0, 0, 0
	for _, k := range keys {
		was, now := prev.Options[k], cur[k]
		id := "option:" + idPart(k) + ":" + short(now)
		if was == now && c.p.Pending[id] == "" {
			continue
		}
		if net.expected(k, was, now) {
			managed++
			continue
		}
		if httpsUpgrade(k, was, now) {
			upgraded++
			continue
		}
		if c.staffAdminEmail(k, was, now) {
			staffEmail++
			continue
		}
		msg := "site option changed since the last audit"
		if was == now {
			msg = "site option changed in an earlier audit, not accepted yet"
		}
		c.flag(Flag{ID: id, Severity: Urgent, Kind: KindOption, Message: msg, Untrusted: k + ": " + was + " -> " + now})
	}
	managed += c.sensitive(net)
	if managed > 0 {
		c.info("%d option changes on network sites the client manages (a new site's, or a URL moved within the network's domains): not flagged", managed)
	}
	if upgraded > 0 {
		c.info("%d site URL options upgraded from http:// to https:// on the same host: not flagged", upgraded)
	}
	if staffEmail > 0 {
		c.info("%d admin_email changes between staff addresses: not flagged", staffEmail)
	}
	c.cron()
}

// httpsUpgrade reports whether key is home or siteurl changing solely from
// http:// to https:// on the exact same host and path.
func httpsUpgrade(key, was, now string) bool {
	switch optionName(key) {
	case "home", "siteurl":
		return strings.HasPrefix(was, "http://") && now == "https://"+strings.TrimPrefix(was, "http://")
	}
	return false
}

// staffAdminEmail reports whether key is admin_email moving from one staff
// domain address to another known staff address (including +tag aliases).
func (c *checker) staffAdminEmail(key, was, now string) bool {
	if optionName(key) != "admin_email" || len(c.p.StaffDomains) == 0 {
		return false
	}
	if !domainIn(was, c.p.StaffDomains) || !domainIn(now, c.p.StaffDomains) {
		return false
	}
	return len(c.p.StaffEmails) == 0 || c.staff[staffAddr(now)]
}

// clientNetwork is what a multisite whose repo sets
// client_manages_network_sites knew at the last audit: its sites and their
// domains. Nil otherwise, and then nothing is expected.
type clientNetwork struct {
	blogs, domains, emails map[string]bool
}

func (c *checker) clientNetwork() *clientNetwork {
	s, prev := c.in.Facts.Site, c.in.Prev
	if c.in.Repo == nil || !c.in.Repo.ClientManagesNetworkSites || s == nil || !s.Multisite || prev == nil {
		return nil
	}
	n := &clientNetwork{blogs: map[string]bool{}, domains: map[string]bool{}, emails: map[string]bool{}}
	for k, v := range prev.Options {
		n.blogs[blogOf(k)] = true
		if k == "home" || strings.HasSuffix(k, ":home") {
			if d := registrable(v); d != "" {
				n.domains[d] = true
				n.emails[d] = true
			}
		}
	}
	for _, d := range c.in.Repo.ClientDomains {
		n.emails[strings.ToLower(d)] = true
	}
	return n
}

// expected: the change is the client's own network work. Every option of a
// site the last audit didn't have; on a known site, home and siteurl moving
// between domains the network already used, and admin_email moving to one of
// those or the repo's client domains. A URL moved anywhere else still flags.
func (n *clientNetwork) expected(key, was, now string) bool {
	if n == nil {
		return false
	}
	if !n.blogs[blogOf(key)] {
		return true
	}
	switch name := optionName(key); name {
	case "home", "siteurl":
		return n.domains[registrable(was)] && n.domains[registrable(now)]
	case "admin_email":
		return domainIn(now, slices.Collect(maps.Keys(n.emails)))
	}
	return false
}

// blogOf is the blog tag of a blog-tagged key ("16:home" → "16"), "" for the
// main site's untagged ones.
func blogOf(key string) string {
	if b, _, ok := strings.Cut(key, ":"); ok {
		if _, err := strconv.Atoi(b); err == nil {
			return b
		}
	}
	return ""
}

// optionName is a key without its blog tag.
func optionName(key string) string {
	if blogOf(key) == "" {
		return key
	}
	_, n, _ := strings.Cut(key, ":")
	return n
}

// registrable is a URL's registrable domain (https://www.client.example/wp →
// client.example), "" when it has none.
func registrable(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(u.Hostname()))
	if err != nil {
		return ""
	}
	return d
}

// sensitive: a sensitive option (theme, upload paths, role definitions, a
// payment gateway's or SMTP plugin's settings) whose value changed since the
// last audit. Only hashes are compared: the values are never collected.
// Role definitions and payment settings are urgent: a skimmer or a role
// handed every capability starts there. On a network the client manages, a
// new site's are counted, not flagged: the count is returned.
func (c *checker) sensitive(net *clientNetwork) int {
	prev := c.in.Prev
	if prev == nil || prev.Sensitive == nil {
		return 0
	}
	managed := 0
	cur := c.in.Facts.Site.Sensitive
	keys := slices.Sorted(maps.Keys(cur))
	for k := range prev.Sensitive {
		if _, ok := cur[k]; !ok {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		was, now := prev.Sensitive[k], cur[k]
		id := "sensitive:" + idPart(k) + ":" + cmp.Or(now, "gone")
		if was == now && c.p.Pending[id] == "" {
			continue
		}
		if net != nil && !net.blogs[blogOf(k)] {
			managed++
			continue
		}
		what := "changed"
		switch {
		case was == "":
			what = "added"
		case now == "":
			what = "removed"
		}
		name := k // without the blog tag ("2:user_roles")
		if _, n, ok := strings.Cut(k, ":"); ok {
			name = n
		}
		urgent := name == "user_roles" || strings.HasSuffix(name, "_settings") && strings.HasPrefix(name, "woocommerce_")
		c.flag(Flag{ID: id, Severity: sev(urgent), Kind: KindOption,
			Message: "sensitive option " + what + " since the last audit (its value isn't collected: look at it in the site)", Untrusted: k})
	}
	return managed
}

// cron: a scheduled hook on a site that the last audit didn't see, flagged
// until accepted. Backdoors often schedule themselves to come back. A hook
// with the prefix of a plugin active on that site is the plugin's own (an
// update adds them), so it's only counted, and so is one a core function
// handles (a WordPress update adds those) and one the site's own code names
// (Repo.Mentions: a deploy that adds a plugin or package adds its hooks).
func (c *checker) cron() {
	prev := c.in.Prev
	if prev == nil || prev.Cron == nil {
		return
	}
	type hit struct{ blog, hook, id string }
	var news []hit
	plugins, core, coded := 0, 0, 0
	for _, blog := range slices.Sorted(maps.Keys(c.in.Facts.Site.Cron)) {
		was, ok := prev.Cron[blog]
		active := c.activeFolders(blog)
		for _, hook := range c.in.Facts.Site.Cron[blog] {
			id := "cron:" + blog + ":" + idPart(hook)
			if (!ok || slices.Contains(was, hook)) && c.p.Pending[id] == "" {
				continue // a site the last audit didn't have: its hooks aren't news
			}
			if slices.Contains(c.in.Facts.Site.CronCore[blog], hook) {
				core++
				continue
			}
			if ownedHook(active, hook) {
				plugins++
				continue
			}
			news = append(news, hit{blog, hook, id})
		}
	}
	var names []string
	for _, h := range news {
		names = append(names, h.hook)
	}
	ours := c.in.Repo.Mentions(names)
	for _, h := range news {
		if ours[h.hook] {
			coded++
			continue
		}
		c.flag(Flag{ID: h.id, Severity: Review, Kind: KindCron,
			Message: "scheduled hook new since the last audit", Untrusted: h.hook + " (site " + h.blog + ")"})
	}
	if plugins > 0 {
		c.info("%d new scheduled hooks belong to active plugins (by their prefix, such as Yoast's wpseo_): not flagged", plugins)
	}
	if core > 0 {
		c.info("%d new scheduled hooks are handled by WordPress core functions: not flagged", core)
	}
	if coded > 0 {
		c.info("%d new scheduled hooks are named in the site's own code (its plugins, packages or theme): not flagged", coded)
	}
}
