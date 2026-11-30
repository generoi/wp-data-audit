// Package browser loads a page the way a first-time visitor's browser does,
// in a headless Chrome with an empty profile, and reports the cookies the
// browser holds afterwards: every domain's, as nothing was clicked, so
// nothing was consented to.
package browser

import (
	"context"
	"strings"
	"time"

	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"

	audit "github.com/generoi/wp-data-audit"
)

// Wait is how long a page gets after its load event, for tags that fire
// late (a tag manager's timers).
const Wait = 5 * time.Second

// slots is how many browsers run at once: a multisite's homes are probed
// together.
var slots = make(chan struct{}, 2)

// Visit loads u in a new headless Chrome with a throwaway profile and
// returns every cookie the browser holds Wait after the page loaded. Chrome
// is found where chromedp looks for it; when there's none, that's the error.
func Visit(ctx context.Context, u string) ([]audit.Cookie, error) {
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	defer func() { <-slots }()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ctx, cancelAlloc := chromedp.NewExecAllocator(ctx, chromedp.DefaultExecAllocatorOptions[:]...)
	defer cancelAlloc()
	ctx, cancelBrowser := chromedp.NewContext(ctx)
	defer cancelBrowser()
	if err := chromedp.Do(ctx, chromedp.Navigate(u), chromedp.Sleep(Wait)); err != nil {
		return nil, err
	}
	// The browser's cookie store, every domain's, not only the page's.
	res, err := chromedp.CallBrowser(ctx, storage.GetCookies, storage.GetCookiesParams{})
	if err != nil {
		return nil, err
	}
	out := make([]audit.Cookie, 0, len(res.Cookies))
	for _, c := range res.Cookies {
		out = append(out, audit.Cookie{Name: c.Name, Domain: strings.TrimPrefix(c.Domain, ".")})
	}
	return out, nil
}
