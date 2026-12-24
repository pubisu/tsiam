# Notes for coding agents

tsiam issues JWTs to Tailscale nodes for workload identity federation. See README.md for what it does.

## Layout

- `client/` and `verify/`: the public packages. Keep both small and stable.
  - `client/`: the Go client for the token API. `tsiam token` uses it.
  - `verify/`: checks tokens, for relying parties written in Go. It imports only the standard library, golang-jwt, and `internal/signing`, which depguard enforces. What it shares with the server, such as the identity claim and the longest lifetimes, is in `internal/signing`.
- `cmd/`: cobra commands (`serve`, `jwks`, `token`, `keygen`, `version`) and startup wiring. Keep logic out of here.
- `internal/`: one package per concern; see the table in README.md. Packages don't import `cmd`.

## Rules

- Configuration goes through viper in `internal/config`. Every option needs a default in `Defaults()`, so it can be set from the environment, and an entry in `tsiam.example.yaml`; tests check both.
- RS256 is the default algorithm because every supported relying party accepts it. Token `aud` is a single string.
- Storage goes through gocloud.dev buckets, encryption through gocloud.dev secrets keepers.
- Handle every error: return it with context, join cleanup errors (`Close`, `Shutdown`) into the returned error, or log it where nothing can be returned, such as a failed HTTP response write. Never assign an error to `_`. golangci-lint's errcheck enforces this, in tests too.
- Error messages and logs must never include key material or key URLs.
- Every package has tests; run `make test` and `go vet ./...` before finishing.
