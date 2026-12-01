module github.com/jason22432150/ci-fleet-spec/poc/sdk

go 1.27.3

require github.com/actions/scaleset v0.5.0

require (
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
)

require github.com/jason22432150/ci-fleet-spec v0.0.0

replace github.com/jason22432150/ci-fleet-spec => ../..
