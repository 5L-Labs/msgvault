package api

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"golang.org/x/net/html"
)

type safeHTMLOptions struct {
	AllowRemoteImages bool
	InlineURL         func(cid string) string
}

var styleValueRe = regexp.MustCompile(`^(?:[a-zA-Z0-9#%.,'" \-+/]*|rgba?\([0-9., %]+\))$`)

var emailStyleProperties = []string{
	"background-color", "color", "font-family", "font-size", "font-style",
	"font-weight", "text-align", "text-decoration", "line-height",
	"vertical-align", "width", "height", "max-width", "min-width", "padding",
	"padding-top", "padding-right", "padding-bottom", "padding-left", "margin",
	"margin-top", "margin-right", "margin-bottom", "margin-left", "border",
	"border-top", "border-right", "border-bottom", "border-left",
	"border-collapse", "border-spacing", "border-color", "border-style",
	"border-width", "white-space", "list-style-type",
}

var emailHTMLPolicy = newEmailHTMLPolicy()

func newEmailHTMLPolicy() *bluemonday.Policy {
	p := bluemonday.UGCPolicy()
	p.AllowURLSchemes("mailto", "http", "https", "cid")
	p.AllowElements("center")
	p.AllowAttrs("width", "height", "align", "valign", "bgcolor", "border",
		"cellpadding", "cellspacing", "colspan", "rowspan").
		OnElements("table", "thead", "tbody", "tfoot", "tr", "td", "th")
	p.AllowAttrs("width", "height", "alt", "src", "align").OnElements("img")
	p.AllowStyles(emailStyleProperties...).
		MatchingHandler(func(v string) bool { return styleValueRe.MatchString(v) }).
		Globally()
	return p
}

var pixelStyleRe = regexp.MustCompile(`(?i)(?:^|;)\s*(?:width|height)\s*:\s*[01](?:px)?\s*(?:;|$)`)

func sanitizeEmailHTML(in string, opts safeHTMLOptions) string {
	clean := emailHTMLPolicy.Sanitize(in)

	var out strings.Builder
	z := html.NewTokenizer(strings.NewReader(clean))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			out.Write(z.Raw())
			continue
		}
		tok := z.Token()
		switch tok.Data {
		case "img":
			if !rewriteEmailImage(&tok, opts) {
				continue
			}
		case "a":
			rewriteEmailLink(&tok)
		}
		out.WriteString(tok.String())
	}
	return out.String()
}

func attrIndex(tok *html.Token, key string) int {
	for i, a := range tok.Attr {
		if a.Key == key {
			return i
		}
	}
	return -1
}

func setAttr(tok *html.Token, key, val string) {
	if i := attrIndex(tok, key); i >= 0 {
		tok.Attr[i].Val = val
		return
	}
	tok.Attr = append(tok.Attr, html.Attribute{Key: key, Val: val})
}

func dropAttr(tok *html.Token, key string) {
	if i := attrIndex(tok, key); i >= 0 {
		tok.Attr = append(tok.Attr[:i], tok.Attr[i+1:]...)
	}
}

func attrValue(tok *html.Token, key string) string {
	if i := attrIndex(tok, key); i >= 0 {
		return tok.Attr[i].Val
	}
	return ""
}

func isTrackingPixel(tok *html.Token) bool {
	dim := func(key string) (int, bool) {
		v := strings.TrimSuffix(strings.TrimSpace(attrValue(tok, key)), "px")
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	w, wOK := dim("width")
	h, hOK := dim("height")
	switch {
	case wOK && w == 0, hOK && h == 0:
		return true
	case wOK && hOK && w <= 1 && h <= 1:
		return true
	}
	return pixelStyleRe.MatchString(attrValue(tok, "style")) &&
		(wOK && w <= 1 || hOK && h <= 1 || (!wOK && !hOK))
}

func rewriteEmailImage(tok *html.Token, opts safeHTMLOptions) bool {
	if isTrackingPixel(tok) {
		return false
	}
	src := strings.TrimSpace(attrValue(tok, "src"))
	lower := strings.ToLower(src)
	switch {
	case strings.HasPrefix(lower, "cid:"):
		cid, err := url.PathUnescape(strings.TrimSpace(src[len("cid:"):]))
		if err != nil || cid == "" || opts.InlineURL == nil {
			return false
		}
		setAttr(tok, "src", opts.InlineURL(strings.Trim(cid, "<>")))
		return true
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return opts.AllowRemoteImages
	default:
		return false
	}
}

func rewriteEmailLink(tok *html.Token) {
	if href := strings.ToLower(strings.TrimSpace(attrValue(tok, "href"))); href != "" &&
		!strings.HasPrefix(href, "http://") && !strings.HasPrefix(href, "https://") &&
		!strings.HasPrefix(href, "mailto:") {
		dropAttr(tok, "href")
	}
	setAttr(tok, "rel", "noopener noreferrer")
	setAttr(tok, "target", "_blank")
}
