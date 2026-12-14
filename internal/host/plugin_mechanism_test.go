package host

import (
	"strings"
	"testing"
)

// The plugin loading mechanism is chosen by configuration
// alone: RATLS_HOST_PLUGIN_MECHANISM unset means the C API
// mechanism (the long-standing default), the two named values
// select their mechanisms, and anything else is refused at
// configuration time with an error naming the value received
// and the accepted set.
func TestPluginMechanismConfig(t *testing.T) {
	// Pin every environment input ConfigFromEnv looks at, so
	// the outcome depends only on the mechanism cases below.
	t.Setenv("RATLS_HOST_PLUGIN", "/tmp/business.so")
	t.Setenv("RATLS_HOST_DB_SOCKET", "/tmp/ratls-test-db.sock")
	t.Setenv("RATLS_HOST_PORT", "")
	t.Setenv("RATLS_CHAIN_ID", "")
	t.Setenv("RATLS_SESSION_TTL_SECONDS", "")
	t.Setenv("RATLS_HOST_PLUGINS_ALLOWED", "")

	for _, tc := range []struct {
		value string
		set   bool
		want  string
	}{
		{set: false, want: PluginMechanismCAPI},
		{value: "capi", set: true, want: PluginMechanismCAPI},
		{value: "goplugin", set: true, want: PluginMechanismGoPlugin},
	} {
		if tc.set {
			t.Setenv("RATLS_HOST_PLUGIN_MECHANISM", tc.value)
		} else {
			t.Setenv("RATLS_HOST_PLUGIN_MECHANISM", "")
		}
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("mechanism %q: %v", tc.value, err)
		}
		if cfg.PluginMechanism != tc.want {
			t.Fatalf("mechanism %q: got %q, want %q", tc.value, cfg.PluginMechanism, tc.want)
		}
	}

	for _, bad := range []string{"bogus", "CAPI", "go-plugin", "plugin"} {
		t.Setenv("RATLS_HOST_PLUGIN_MECHANISM", bad)
		_, err := ConfigFromEnv()
		if err == nil {
			t.Fatalf("mechanism %q was accepted", bad)
		}
		if !strings.Contains(err.Error(), `"`+bad+`"`) ||
			!strings.Contains(err.Error(), PluginMechanismCAPI) ||
			!strings.Contains(err.Error(), PluginMechanismGoPlugin) {
			t.Fatalf("refusal of %q does not name the value and the accepted set: %v", bad, err)
		}
	}
}

// The loader dispatch refuses an unknown mechanism with the
// same naming, without touching the file system.
func TestLoadPluginUnknownMechanism(t *testing.T) {
	_, err := loadPlugin("/nonexistent/business.so", "bogus", nil)
	if err == nil {
		t.Fatal("unknown mechanism was accepted")
	}
	if !strings.Contains(err.Error(), `"bogus"`) ||
		!strings.Contains(err.Error(), PluginMechanismCAPI) ||
		!strings.Contains(err.Error(), PluginMechanismGoPlugin) {
		t.Fatalf("dispatch refusal does not name the value and the accepted set: %v", err)
	}
}
