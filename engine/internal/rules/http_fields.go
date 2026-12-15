package rules

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/devitex-soft/argus/engine/internal/model"
)

func httpAction(action string) bool {
	return action == "proxy.access" || action == "http.request" || action == "http.attack"
}

// GroupsByHTTPClient identifies rules whose incident subject is the canonical
// client address, even when the event's actor is a login.
func (r *Rule) GroupsByHTTPClient() bool {
	switch NormGroupBy(r.GroupBy()) {
	case "http.client_ip", "http.client_ip,node", "node,http.client_ip":
		return true
	}
	return false
}

// Missing or invalid clients must not collapse into one source. Use the same
// key for IPv4-mapped addresses and their IPv4 spelling.
func httpClientIP(e *model.Event) string {
	if !httpAction(e.Action) {
		return ""
	}
	ip, err := netip.ParseAddr(e.SrcIP)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.Unmap().IsUnspecified() {
		return ""
	}
	return ip.Unmap().String()
}

// WAF uses "METHOD URI", proxies also send "service/path". Count paths,
// never query parameters, URL fragments, hosts or HTTP methods. Don't decode
// or clean the path: routing semantics depend on the receiving service.
func httpPath(e *model.Event) string {
	if !httpAction(e.Action) {
		return ""
	}
	target := strings.TrimSpace(e.Object)
	if end := strings.IndexAny(target, "?#"); end >= 0 {
		target = target[:end]
	}
	if method, rest, ok := strings.Cut(target, " "); ok && !strings.Contains(method, "/") {
		target = strings.TrimSpace(rest)
	}
	if before, rest, ok := strings.Cut(target, "://"); ok && (strings.EqualFold(before, "http") || strings.EqualFold(before, "https")) {
		target = rest
	} else if !strings.HasPrefix(target, "/") && e.Action != "proxy.access" {
		return ""
	}
	if start := strings.IndexByte(target, '/'); start >= 0 {
		return target[start:]
	}
	return ""
}

// Only the first product token counts. A list of libraries in a comment or a
// new minor version of the same client must not add another family.
var clientVersion = regexp.MustCompile("^[0-9]+([.][0-9]+){0,3}$")

func httpClientFamily(e *model.Event) string {
	if !httpAction(e.Action) {
		return ""
	}
	token := strings.TrimSpace(e.Attrs["user_agent"])
	if end := strings.IndexAny(token, " \t"); end >= 0 {
		token = token[:end]
	}
	if len(token) > 64 {
		return ""
	}
	name, version, ok := strings.Cut(token, "/")
	if !ok || !clientVersion.MatchString(version) {
		return ""
	}
	switch name = strings.ToLower(name); name {
	case "curl", "wget", "norma":
		return name
	case "python-requests", "python-httpx", "python-urllib":
		return "python"
	case "aws-cli", "boto3":
		return "aws"
	}
	return ""
}
