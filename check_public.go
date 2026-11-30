package audit

import (
	"regexp"
	"strings"
	"time"
)

// trackerCookie are the names analytics and advertising tags give their
// cookies: never strictly necessary, so necessary_cookies can't list them.
var trackerCookie = regexp.MustCompile(`^(?:_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_clck|_clsk|_uet|_pk_|_ttp|li_|IDE$|test_cookie$)`)

// public: what each site's public URL gives away.
func (c *checker) public() {
	for _, s := range c.in.Facts.Web.Sites {
		host := strings.TrimPrefix(strings.TrimPrefix(s.Home, "https://"), "http://")
		if s.Err != "" {
			c.problem("%s didn't answer: %s", s.Home, s.Err)
			continue
		}
		if !s.CertExpiry.IsZero() && s.CertExpiry.Sub(c.now()) < 14*24*time.Hour {
			c.flag(Flag{ID: "cert:" + idPart(host) + ":" + s.CertExpiry.UTC().Format("20060102"), Severity: Urgent, Kind: KindPublic,
				Message: "the TLS certificate expires within two weeks", Untrusted: host + " until " + s.CertExpiry.UTC().Format("2006-01-02")})
		}
		if len(s.Users) > 0 {
			c.flag(Flag{ID: "rest-users:" + idPart(host), Severity: Review, Kind: KindPublic,
				Message: "the REST API lists users to anyone, login slugs included (the REST wall isn't holding)", Untrusted: host + ": " + strings.Join(s.Users, ", ")})
		}
		if s.AuthorSlug != "" {
			c.flag(Flag{ID: "author-enum:" + idPart(host), Severity: Review, Kind: KindPublic,
				Message: "?author=1 redirects to the author's slug, which gives away a login name", Untrusted: host + ": " + s.AuthorSlug})
		}
		if s.XMLRPC {
			c.flag(Flag{ID: "xmlrpc:" + idPart(host), Severity: Review, Kind: KindPublic,
				Message: "XML-RPC answers: system.multicall lets one request try many passwords; disable it unless an app needs it", Untrusted: host})
		}
		if s.Listing {
			c.flag(Flag{ID: "listing:uploads:" + idPart(host), Severity: Urgent, Kind: KindPublic,
				Message: "the web server lists the uploads folder's files", Untrusted: host})
		}
		if len(s.Headers) > 0 {
			c.flag(Flag{ID: "headers:" + idPart(host) + ":" + short(s.Headers...), Severity: Review, Kind: KindPublic,
				Message: "security headers missing on the home page", Untrusted: host + ": " + strings.Join(s.Headers, ", ")})
		}
		for _, t := range s.Trackers {
			c.flag(Flag{ID: "consent-missing:" + idPart(host) + ":" + t, Severity: Review, Kind: KindPublic,
				Message: "a tracker starts on the home page before any consent tool or consent default", Untrusted: host + ": " + t})
		}
		if s.BrowserErr != "" {
			c.problem("%s: cookies before consent not checked: %s", s.Home, s.BrowserErr)
		}
		// Every cookie a first-time visitor gets is flagged, unless the repo
		// lists it as strictly necessary.
		for _, k := range s.Cookies {
			msg := "a cookie is set on the home page before consent (strictly necessary? list it in data-audit.json's necessary_cookies)"
			if trackerCookie.MatchString(k.Name) {
				msg = "a tracker's cookie is set on the home page before consent"
			} else if c.in.Repo.necessaryCookie(k.Name) {
				continue
			}
			c.flag(Flag{ID: "cookie:" + idPart(host) + ":" + idPart(k.Domain+"/"+k.Name), Severity: Review, Kind: KindPublic,
				Message: msg, Untrusted: host + ": " + k.Name + " on " + k.Domain})
		}
	}
}
