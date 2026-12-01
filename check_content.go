package audit

import (
	"fmt"
	"strings"
)

// content: scripts, iframes, JavaScript and data URLs, PHP calls and hidden
// links in posts, meta, options, terms and comments. One flag per distinct
// value, so one accepted value (a GTM snippet, a YouTube iframe) is accepted
// wherever it appears.
func (c *checker) content() {
	s := c.in.Facts.Site
	for _, m := range s.Content {
		var where []string
		pin := []string{fmt.Sprint(m.Count)}
		for _, x := range m.At {
			pin = append(pin, fmt.Sprintf("%d/%s/%d/%s/%s", x.Blog, x.Table, x.ID, x.Field, x.Key))
			w := ""
			if s.Multisite {
				w = fmt.Sprintf("blog %d ", x.Blog)
			}
			switch {
			case x.Table == "options":
				w += "option " + x.Key
			case x.Key != "":
				w += fmt.Sprintf("%s %d %s", x.Table, x.ID, x.Key)
			default:
				w += fmt.Sprintf("%s %d %s", x.Table, x.ID, x.Field)
			}
			where = append(where, w)
		}
		if more := m.Count - len(m.At); more > 0 {
			where = append(where, fmt.Sprintf("and %d more", more))
		}
		msg := m.Kind + " in content"
		switch {
		case m.Encoded:
			msg += " (encoded)"
		case m.Escaped:
			// Judged as if plain: an editor's escaped embed is no obfuscation.
			msg += " (HTML-escaped)"
		}
		c.flag(Flag{ID: "content:" + m.Hash, Severity: sev(m.Kind == "php-call" || m.Encoded), Kind: KindContent,
			Message: msg, Untrusted: m.Snippet + " | at " + strings.Join(where, "; "), Pin: short(pin...)})
	}
	if s.ContentTruncated {
		c.problem("content scan stopped at its limit: more matches than listed")
	}
}
