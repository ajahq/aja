package server

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/ajahq/aja/internal/config"
)

// parseWebhookURL resolves a webhook's delivery URL: exactly one of URL and
// URLFile is used. URLFile is read once at startup and trimmed. The file's
// contents are never included in a returned error; only the webhook name and
// the file path are (secret Slack URLs never in logs or errors).
// The scheme must be https (or http only when Insecure), the same rule as for
// URL.
func parseWebhookURL(h config.Webhook) (*url.URL, error) {
	var raw string
	switch {
	case h.URL != "" && h.URLFile != "":
		return nil, fmt.Errorf("webhooks[%s]: exactly one of url and url_file is required, both are set", h.Name)
	case h.URL != "":
		raw = h.URL
	case h.URLFile != "":
		b, err := os.ReadFile(h.URLFile)
		if err != nil {
			return nil, fmt.Errorf("webhooks[%s].url_file %s: %v", h.Name, h.URLFile, err)
		}
		raw = strings.TrimSpace(string(b))
	default:
		return nil, fmt.Errorf("webhooks[%s]: exactly one of url and url_file is required, neither is set", h.Name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		if h.URLFile != "" {
			return nil, fmt.Errorf("webhooks[%s].url_file %s: URL is invalid", h.Name, h.URLFile)
		}
		return nil, fmt.Errorf("webhooks[%s].url: %w", h.Name, err)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !h.Insecure) {
		if h.URLFile != "" {
			return nil, fmt.Errorf("webhooks[%s].url_file %s: scheme must be https (or http with insecure)", h.Name, h.URLFile)
		}
		return nil, fmt.Errorf("webhooks[%s].url: scheme must be https (or http with insecure)", h.Name)
	}
	return u, nil
}
