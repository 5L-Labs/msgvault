# Message Export Feed (Fork Overlay)

Read-only owner-only endpoints serving one archived message for downstream consumers (reverse proxies, safety filters, link-swapping middleware):

```text
GET /api/v1/messages/{id}/export?format=json|html|safe-html|text|eml[&images=true]
GET /api/v1/messages/by-source/{source_message_id}/export?format=...
```

Mounted directly on the server `http.ServeMux` (alongside `/mcp`) so it inherits owner authentication, rate limiting, and security headers without altering upstream's Huma OpenAPI spec or `APISchemaVersion`.

| `format` | Body | `Content-Type` |
| --- | --- | --- |
| `json` (default) | Metadata, bodies, `headers`, `inline` (`cid` -> `/inline` URL), attachments | `application/json` |
| `html` | Decoded HTML body (**unsanitized**, `Content-Security-Policy: sandbox`) | `text/html; charset=utf-8` |
| `safe-html` | Sanitized HTML (`bluemonday` + CSS allowlist + `cid:` rewrite + 1x1 pixel drop, `CSP: sandbox`) | `text/html; charset=utf-8` |
| `text` | Plain-text body | `text/plain; charset=utf-8` |
| `eml` | Raw stored MIME (`Content-Disposition: attachment`) | `message/rfc822` |
