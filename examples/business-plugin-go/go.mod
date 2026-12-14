module example.com/business-plugin

go 1.27.0

require github.com/rqlite/rqlite/v10/pluginapi v0.0.0

// The contract module is referenced by a replace to its source
// directory, here and in the framework host's module alike, so
// the package both sides share is built from byte-identical
// source: plugin.Open verifies the shared packages' build
// identity, and a replace to one source tree makes that
// identity hold by construction. An author whose plugin lives
// outside this repository points the replace at their own
// checkout of the contract module (or vendors it), and builds
// with the same Go toolchain that built the host.
replace github.com/rqlite/rqlite/v10/pluginapi => ../../pluginapi
