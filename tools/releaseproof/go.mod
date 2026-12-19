module github.com/rqlite/rqlite/v10/tools/releaseproof

go 1.27.0

require (
	github.com/consensys/gnark v0.16.5
	github.com/rqlite/rqlite/v10 v10.0.0
)

replace github.com/rqlite/rqlite/v10 => ../..

replace github.com/armon/go-metrics => github.com/hashicorp/go-metrics v0.5.1

replace github.com/rqlite/rqlite/v10/pluginapi => ../../pluginapi

replace github.com/rqlite/rqlite/v10/initapi => ../../initapi
