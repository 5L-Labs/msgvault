package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go.kenn.io/msgvault/internal/mime"
	"go.kenn.io/msgvault/internal/query"
)

// Export formats served by GET /api/v1/messages/{id}/export.
const (
	exportFormatHTML     = "html"
	exportFormatSafeHTML = "safe-html"
	exportFormatText     = "text"
	exportFormatEML      = "eml"
	exportFormatJSON     = "json"
)

// MessageExport is the format=json body of the message export feed.
type MessageExport struct {
	ID              int64                 `json:"id"`
	SourceMessageID string                `json:"source_message_id"`
	RFC822MessageID string                `json:"rfc822_message_id"`
	Subject         string                `json:"subject"`
	SentAt          string                `json:"sent_at"`
	From            []MessageExportAddr   `json:"from"`
	To              []MessageExportAddr   `json:"to"`
	Cc              []MessageExportAddr   `json:"cc"`
	Bcc             []MessageExportAddr   `json:"bcc"`
	Headers         map[string]string     `json:"headers"`
	BodyText        string                `json:"body_text"`
	BodyHTML        string                `json:"body_html"`
	Inline          map[string]string     `json:"inline"`
	Attachments     []MessageExportAttach `json:"attachments"`
}

// MessageExportAddr is one address in a MessageExport.
type MessageExportAddr struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// MessageExportAttach is attachment metadata in a MessageExport.
type MessageExportAttach struct {
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
	Size     int64  `json:"size"`
}

// mountExportRoutes mounts fork-only read-only message export endpoints
// directly on mux (like mountNativeMCP), inheriting the server's full security,
// rate-limiting, timeout, and cache-control middleware stack without polluting
// upstream's Huma OpenAPI spec or generated client artifacts.
func (s *Server) mountExportRoutes(mux *http.ServeMux) {
	wrapOwnerOnly := func(next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			auth := s.requestAuthentication(r)
			switch auth.Mode {
			case AuthModeDelegated, AuthModeRequired:
				s.logUnauthorizedAPIRequest(r)
				writeError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing API key")
				return
			case AuthModeRemoteClient:
				writeError(w, http.StatusForbidden, "forbidden", "Operation is not available to remote clients")
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/messages/{id}/export", wrapOwnerOnly(s.handleExportMessage))
	mux.HandleFunc("GET /api/v1/messages/by-source/{source_message_id}/export", wrapOwnerOnly(s.handleExportMessageBySource))
}

func (s *Server) handleExportMessage(w http.ResponseWriter, r *http.Request) {
	s.exportMessage(w, r, false)
}

func (s *Server) handleExportMessageBySource(w http.ResponseWriter, r *http.Request) {
	s.exportMessage(w, r, true)
}

func (s *Server) exportMessage(w http.ResponseWriter, r *http.Request, bySource bool) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = exportFormatJSON
	}
	switch format {
	case exportFormatHTML, exportFormatSafeHTML, exportFormatText, exportFormatEML, exportFormatJSON:
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "format must be one of html, safe-html, text, eml, json")
		return
	}

	allowImages, _, err := queryBool(r, "images")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_images", "images must be a boolean")
		return
	}

	engine := s.queryEngineForContext(r.Context())
	if engine == nil {
		writeError(w, http.StatusServiceUnavailable, "engine_unavailable", "Query engine not available")
		return
	}

	var msg *query.MessageDetail
	if bySource {
		msg, err = engine.GetMessageBySourceID(r.Context(), r.PathValue("source_message_id"), nil)
	} else {
		var id int64
		id, err = strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_id", "Message ID must be a number")
			return
		}
		msg, err = engine.GetMessage(r.Context(), id)
	}
	switch {
	case err != nil && isEngineUnsupported(err):
		writeError(w, http.StatusNotImplemented, "not_supported", "Message export is not available on this engine")
		return
	case err != nil:
		if s.writeIfContextError(w, err) {
			return
		}
		s.logger.Error("failed to load message for export", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to retrieve message")
		return
	case msg == nil:
		writeError(w, http.StatusNotFound, "not_found", "Message not found")
		return
	}

	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")

	if format == exportFormatEML {
		raw, rawErr := s.exportRaw(r.Context(), engine, msg.ID)
		if rawErr != nil {
			if s.writeIfContextError(w, rawErr) {
				return
			}
			s.logger.Error("failed to load raw MIME for export", "error", rawErr, "id", msg.ID)
			writeError(w, http.StatusInternalServerError, "internal_error", "Failed to load message")
			return
		}
		if raw == nil {
			writeError(w, http.StatusNotFound, "no_raw", "No raw MIME is stored for this message")
			return
		}
		h.Set("Content-Type", "message/rfc822")
		h.Set("Content-Disposition", `attachment; filename="`+strconv.FormatInt(msg.ID, 10)+`.eml"`)
		// #nosec G705 -- served as message/rfc822 attachment with X-Content-Type-Options: nosniff.
		_, _ = w.Write(raw)
		return
	}

	// Only load and parse raw MIME when the requested body is missing from
	// message_bodies, or when format=json needs extra MIME headers and CID URLs.
	bodyHTML, bodyText := msg.BodyHTML, msg.BodyText
	needsParsed := format == exportFormatJSON ||
		(format == exportFormatText && bodyText == "") ||
		((format == exportFormatHTML || format == exportFormatSafeHTML) && bodyHTML == "")

	var parsed *mime.Message
	if needsParsed {
		raw, rawErr := s.exportRaw(r.Context(), engine, msg.ID)
		if rawErr != nil {
			if s.writeIfContextError(w, rawErr) {
				return
			}
			s.logger.Error("failed to load raw MIME for export", "error", rawErr, "id", msg.ID)
			writeError(w, http.StatusInternalServerError, "internal_error", "Failed to load message")
			return
		}
		if len(raw) > 0 && len(raw) <= maxInlineRawBytes {
			if p, perr := mime.Parse(raw); perr == nil {
				parsed = p
			}
		}
		if parsed != nil {
			if bodyHTML == "" {
				bodyHTML = parsed.BodyHTML
			}
			if bodyText == "" {
				bodyText = parsed.BodyText
			}
		}
	}

	switch format {
	case exportFormatText:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		// #nosec G705 -- served as text/plain; charset=utf-8 with X-Content-Type-Options: nosniff.
		_, _ = w.Write([]byte(bodyText))
	case exportFormatHTML, exportFormatSafeHTML:
		if bodyHTML == "" {
			writeError(w, http.StatusNotFound, "no_html_body", "Message has no HTML body")
			return
		}
		out := bodyHTML
		if format == exportFormatSafeHTML {
			out = sanitizeEmailHTML(bodyHTML, safeHTMLOptions{
				AllowRemoteImages: allowImages,
				InlineURL:         func(cid string) string { return exportInlineURL(msg.ID, cid) },
			})
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "sandbox")
		// #nosec G705 -- HTML export feed isolated by Content-Security-Policy: sandbox and nosniff.
		_, _ = w.Write([]byte(out))
	case exportFormatJSON:
		writeJSON(w, http.StatusOK, buildMessageExport(msg, bodyHTML, bodyText, parsed))
	}
}

func exportInlineURL(id int64, cid string) string {
	return "/api/v1/messages/" + strconv.FormatInt(id, 10) + "/inline?cid=" + url.QueryEscape(cid)
}

func (s *Server) exportRaw(ctx context.Context, engine query.Engine, id int64) ([]byte, error) {
	var (
		raw []byte
		err error
	)
	if reader, ok := s.store.(archivedMessageRawReader); ok {
		raw, err = reader.GetArchivedMessageRaw(ctx, id)
	} else {
		raw, err = engine.GetMessageRaw(ctx, id)
	}
	if err != nil {
		if isEngineUnsupported(err) || errors.Is(err, errInlineRawNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return raw, nil
}

func exportAddrs(in []query.Address) []MessageExportAddr {
	out := make([]MessageExportAddr, 0, len(in))
	for _, a := range in {
		out = append(out, MessageExportAddr{Name: a.Name, Email: a.Email})
	}
	return out
}

func buildMessageExport(msg *query.MessageDetail, bodyHTML, bodyText string, parsed *mime.Message) MessageExport {
	exp := MessageExport{
		ID:              msg.ID,
		SourceMessageID: msg.SourceMessageID,
		RFC822MessageID: msg.RFC822MessageID,
		Subject:         msg.Subject,
		SentAt:          msg.SentAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		From:            exportAddrs(msg.From),
		To:              exportAddrs(msg.To),
		Cc:              exportAddrs(msg.Cc),
		Bcc:             exportAddrs(msg.Bcc),
		Headers:         map[string]string{},
		BodyText:        bodyText,
		BodyHTML:        bodyHTML,
		Inline:          map[string]string{},
		Attachments:     []MessageExportAttach{},
	}
	if parsed != nil {
		if len(parsed.ReplyTo) > 0 {
			exp.Headers["Reply-To"] = parsed.ReplyTo[0].Email
		}
		if parsed.InReplyTo != "" {
			exp.Headers["In-Reply-To"] = parsed.InReplyTo
		}
		if len(parsed.References) > 0 {
			exp.Headers["References"] = strings.Join(parsed.References, " ")
		}
		if parsed.ListID != "" {
			exp.Headers["List-Id"] = parsed.ListID
		}
		for _, att := range parsed.Attachments {
			if att.IsInline && att.ContentID != "" && strings.HasPrefix(strings.ToLower(att.ContentType), "image/") &&
				!strings.HasPrefix(strings.ToLower(att.ContentType), "image/svg") {
				exp.Inline[att.ContentID] = exportInlineURL(msg.ID, att.ContentID)
			}
		}
	}
	for _, att := range msg.Attachments {
		exp.Attachments = append(exp.Attachments, MessageExportAttach{Filename: att.Filename, MimeType: att.MimeType, Size: att.Size})
	}
	return exp
}
