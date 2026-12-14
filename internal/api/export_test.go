package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/msgvault/internal/config"
	"go.kenn.io/msgvault/internal/query"
	"go.kenn.io/msgvault/internal/query/querytest"
)

const hostileHTML = `<html><head><meta http-equiv="refresh" content="0;url=http://evil.example/">` +
	`<style>body{background:url(http://evil.example/css)}</style></head><body onload="steal()">` +
	`<script>alert(1)</script><p onclick="x()" style="color:red;background:url(javascript:1)">Hello ` +
	`<a href="javascript:alert(1)">js</a> <a href="https://ok.example/p">ok</a> <a href="/relative">rel</a></p>` +
	`<form action="http://evil.example/"><input name="q"></form><iframe src="http://evil.example/"></iframe>` +
	`<img src="https://remote.example/photo.png" alt="remote">` +
	`<img src="https://track.example/p.gif" width="1" height="1">` +
	`<img src="cid:logo@example" alt="logo">` +
	`<table width="100%"><tr><td bgcolor="#eee" style="padding:4px">cell</td></tr></table></body></html>`

func exportTestServer(t *testing.T, engine *querytest.MockEngine) *Server {
	t.Helper()
	return newTestServerWithEngine(t, engine)
}

func exportGet(t *testing.T, srv *Server, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	return w
}

func exportEngine() *querytest.MockEngine {
	raw := rawMIMEWithInlineImage("logo@example", "image/png", []byte{0x89, 'P', 'N', 'G'})
	eng := &querytest.MockEngine{
		Messages: map[int64]*query.MessageDetail{
			1: {
				ID: 1, SourceMessageID: "gmail1", Subject: "Hi", SentAt: time.Unix(1700000000, 0),
				From:     []query.Address{{Email: "a@example.com", Name: "A"}},
				To:       []query.Address{{Email: "b@example.com"}},
				BodyText: "plain body", BodyHTML: hostileHTML,
			},
			2: {ID: 2, SourceMessageID: "latin1", Subject: "Latin"},
		},
		MessagesBySourceID: map[string]*query.MessageDetail{
			"gmail1": {ID: 1, SourceMessageID: "gmail1", BodyHTML: "<p>by source</p>"},
		},
		RawMessages: map[int64][]byte{
			1: raw,
			2: []byte("MIME-Version: 1.0\r\nSubject: Latin\r\nContent-Type: text/html; charset=iso-8859-1\r\n" +
				"Content-Transfer-Encoding: 8bit\r\n\r\n<p>caf\xe9 cr\xe8me</p>\r\n"),
		},
	}
	eng.GetMessageFunc = func(_ context.Context, id int64) (*query.MessageDetail, error) {
		return eng.Messages[id], nil
	}
	return eng
}

func TestExportSafeHTMLStripsActiveContentAndSkipsRawLoad(t *testing.T) {
	t.Parallel()
	eng := exportEngine()
	// Message 1 already has BodyHTML in message_bodies; safe-html must not read raw MIME.
	eng.GetMessageRawFunc = func(context.Context, int64) ([]byte, error) {
		return nil, errors.New("unexpected raw MIME read when BodyHTML is present")
	}
	w := exportGet(t, exportTestServer(t, eng), "/api/v1/messages/1/export?format=safe-html")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := w.Body.String()
	for _, banned := range []string{
		"<script", "alert(1)", "onload", "onclick", "<form", "<input", "<iframe", "<meta", "<style",
		"javascript:", "evil.example", "remote.example", "track.example", `href="/relative"`, "url(",
	} {
		assert.NotContains(t, strings.ToLower(body), banned)
	}
	assert.Contains(t, body, "Hello")
	assert.Contains(t, body, `href="https://ok.example/p"`)
	assert.Contains(t, body, `rel="noopener noreferrer"`)
	assert.Contains(t, body, `target="_blank"`)
	assert.Contains(t, body, "/api/v1/messages/1/inline?cid=logo%40example")
	assert.NotContains(t, body, "cid:")
	assert.Contains(t, body, "<table")
	assert.Contains(t, body, "color: red")
	assert.Equal(t, "sandbox", w.Header().Get("Content-Security-Policy"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
}

func TestExportSafeHTMLRemoteImagesBooleanOptIn(t *testing.T) {
	t.Parallel()
	srv := exportTestServer(t, exportEngine())
	for _, flag := range []string{"1", "true"} {
		body := exportGet(t, srv, "/api/v1/messages/1/export?format=safe-html&images="+flag).Body.String()
		assert.Contains(t, body, "https://remote.example/photo.png", flag)
		assert.NotContains(t, body, "track.example", flag)
	}
	assert.Equal(t, http.StatusBadRequest, exportGet(t, srv, "/api/v1/messages/1/export?format=safe-html&images=bogus").Code)
}

func TestExportFormatsAndFallbacks(t *testing.T) {
	t.Parallel()
	srv := exportTestServer(t, exportEngine())

	wHTML := exportGet(t, srv, "/api/v1/messages/1/export?format=html")
	require.Equal(t, http.StatusOK, wHTML.Code)
	assert.Equal(t, hostileHTML, wHTML.Body.String())
	assert.Equal(t, "sandbox", wHTML.Header().Get("Content-Security-Policy"))

	wText := exportGet(t, srv, "/api/v1/messages/1/export?format=text")
	require.Equal(t, http.StatusOK, wText.Code)
	assert.Equal(t, "plain body", wText.Body.String())

	wEML := exportGet(t, srv, "/api/v1/messages/1/export?format=eml")
	require.Equal(t, http.StatusOK, wEML.Code)
	assert.Equal(t, "message/rfc822", wEML.Header().Get("Content-Type"))
	assert.Contains(t, wEML.Body.String(), "Content-ID: <logo@example>")

	wJSON := exportGet(t, srv, "/api/v1/messages/1/export")
	require.Equal(t, http.StatusOK, wJSON.Code)
	var got MessageExport
	require.NoError(t, json.Unmarshal(wJSON.Body.Bytes(), &got))
	assert.Equal(t, "Hi", got.Subject)
	assert.Equal(t, "/api/v1/messages/1/inline?cid=logo%40example", got.Inline["logo@example"])

	// Non-UTF-8 raw MIME fallback when message_bodies has no HTML.
	wLatin := exportGet(t, srv, "/api/v1/messages/2/export?format=safe-html")
	require.Equal(t, http.StatusOK, wLatin.Code)
	assert.Contains(t, wLatin.Body.String(), "café crème")

	wSrc := exportGet(t, srv, "/api/v1/messages/by-source/gmail1/export?format=html")
	require.Equal(t, http.StatusOK, wSrc.Code)
	assert.Equal(t, "<p>by source</p>", wSrc.Body.String())

	assert.Equal(t, http.StatusNotFound, exportGet(t, srv, "/api/v1/messages/999/export?format=html").Code)
	assert.Equal(t, http.StatusNotFound, exportGet(t, srv, "/api/v1/messages/by-source/nope/export").Code)
	assert.Equal(t, http.StatusBadRequest, exportGet(t, srv, "/api/v1/messages/abc/export").Code)
	assert.Equal(t, http.StatusBadRequest, exportGet(t, srv, "/api/v1/messages/1/export?format=pdf").Code)
}

func TestExportRequiresOwnerAuth(t *testing.T) {
	t.Parallel()
	srv := NewServerWithOptions(ServerOptions{
		Config: &config.Config{Server: config.ServerConfig{APIPort: 8080, APIKey: "secret-key"}},
		Store:  &mockStore{stats: &StoreStats{}}, Engine: exportEngine(), Logger: testLogger(),
	})
	assert.Equal(t, http.StatusUnauthorized, exportGet(t, srv, "/api/v1/messages/1/export").Code)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/messages/1/export?format=text", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}
