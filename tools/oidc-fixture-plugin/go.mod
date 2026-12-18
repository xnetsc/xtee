module example.com/oidc-fixture-plugin

go 1.27.0

require github.com/rqlite/rqlite/v10/pluginapi v0.0.0

// The contract module is referenced by a replace to its source
// directory, as in examples/business-plugin-go, so the package
// both sides share is built from byte-identical source and
// plugin.Open's build-identity check holds by construction.
replace github.com/rqlite/rqlite/v10/pluginapi => ../../pluginapi
