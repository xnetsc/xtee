package registry

import (
	"encoding/json"
	"fmt"
	"strings"
)

// The RPC endpoint value, everywhere it lives (the bootstrap
// configuration value, the resolved configuration record, and
// the contract's own ratls.config.rpc entry), names the
// endpoint set contract reads are served through. The value
// is one endpoint written as its bare URL, exactly as it has
// always been, or several endpoints written as a JSON array
// of URL strings — the same list encoding the channel's node
// list and NTP server entries already use (ParseNodeList,
// ParseNTPServers). There is no other configuration surface:
// the set multiplies in the place the single address has
// always lived.

// parseEndpoints parses an endpoint value into its endpoint
// set. An empty value parses to no endpoints. A value that
// opens with '[' must be a JSON array of endpoint strings;
// anything else is the bare single endpoint. Duplicate
// endpoints collapse, keeping the first occurrence's place:
// an endpoint listed twice is one endpoint, and drawing it
// twice is not a pair.
func parseEndpoints(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.HasPrefix(raw, "[") {
		return []string{raw}, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("RPC endpoint list is not a JSON array of endpoint strings: %w", err)
	}
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, e := range list {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out, nil
}

// encodeEndpoints renders an endpoint set in the value form:
// no endpoints render empty, one endpoint renders as its bare
// URL (the form a single-endpoint configuration has always
// carried), and several render as the JSON array. Two sets
// with the same endpoints in the same order encode
// identically, so encoded values compare directly.
func encodeEndpoints(endpoints []string) string {
	switch len(endpoints) {
	case 0:
		return ""
	case 1:
		return endpoints[0]
	}
	b, err := json.Marshal(endpoints)
	if err != nil {
		return ""
	}
	return string(b)
}

// endpointsText renders an endpoint set for the log: each
// endpoint reduced to scheme and host by endpointText, so an
// address's credentials never reach the log however many
// endpoints the set holds.
func endpointsText(endpoints []string) string {
	if len(endpoints) == 0 {
		return "(none)"
	}
	parts := make([]string, len(endpoints))
	for i, e := range endpoints {
		parts[i] = endpointText(e)
	}
	return strings.Join(parts, ", ")
}

// rpcText renders a stored endpoint value (a bare URL or an
// encoded set) for the log, through endpointsText when the
// value parses as a set and through endpointText otherwise.
func rpcText(raw string) string {
	endpoints, err := parseEndpoints(raw)
	if err != nil || len(endpoints) == 0 {
		return endpointText(raw)
	}
	return endpointsText(endpoints)
}
