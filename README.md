# tsiam

tsiam gives every node in a [Tailscale](https://tailscale.com) tailnet an identity for workload identity federation. A node asks tsiam for a token over the tailnet. tsiam checks who the node is with Tailscale, and returns a short-lived JWT that AWS, Microsoft Entra ID, Google Cloud, OpenAI, Anthropic, and other relying parties accept in exchange for their own credentials. No static secrets are handed out.

## How it works

1. tsiam joins your tailnet as a node, with an HTTPS certificate for its MagicDNS name, such as `tsiam.example.ts.net`.
2. A node sends `POST https://tsiam.example.ts.net/v1/token` with the audience it needs.
3. tsiam asks Tailscale who the caller is. It checks that the node is in the same tailnet and that its key hasn't expired, and that the audience is in tsiam's configuration and in the node's grants in the Tailscale ACL policy.
4. tsiam returns a JWT, signed with RS256 by default, that names the node.
5. The relying party verifies the token with the public keys in tsiam's JWKS. It finds them in one of three ways:
   - **Published to a bucket (recommended):** tsiam writes the discovery document and JWKS to [Cloudflare R2](#cloudflare-r2), S3, Google Cloud Storage, Azure Blob Storage, or a directory, for a static host to serve at `issuer.url`. Relying parties never connect to tsiam.
   - **Tailscale Funnel:** tsiam serves them from its own node on the internet, which [exposes it to denial-of-service attacks](#tailscale-funnel). The token endpoint is never reachable through Funnel.
   - **Uploaded:** `tsiam jwks` prints the key set to upload to Google Cloud, OpenAI, or Anthropic.

## Quick start

1. Create a key that encrypts the signing keys at rest:

   ```sh
   tsiam keygen -o /etc/tsiam/encryption.key
   ```

2. Create `/etc/tsiam/tsiam.yaml`:

   ```yaml
   tailscale:
     state_dir: /var/lib/tsiam/tailscale
     tags: [tag:tsiam]
   issuer:
     url: https://oidc.example.com
     audiences: [sts.amazonaws.com, api://AzureADTokenExchange]
   signing:
     bucket: file:///var/lib/tsiam/keys
     encryption_key: hpke:///etc/tsiam/encryption.key
   publish:
     bucket: s3://oidc-example-com?region=us-east-1
   ```

3. Start tsiam. The auth key is only needed for the first login:

   ```sh
   TSIAM_TAILSCALE_AUTH_KEY=tskey-auth-... tsiam serve
   ```

   Or with Docker, where every option can come from the environment. Keep the encryption key in a secret manager: without it, the stored signing keys can't be read.

   ```sh
   export HPKE_KEY="$(docker run --rm ghcr.io/<owner>/tsiam:latest keygen)"
   docker run -d --name tsiam \
     -v tsiam-state:/var/lib/tsiam \
     -e HPKE_KEY -e TSIAM_SIGNING_ENCRYPTION_KEY=hpke://env/HPKE_KEY \
     -e TSIAM_TAILSCALE_AUTH_KEY=tskey-auth-... \
     -e TSIAM_ISSUER_URL=https://oidc.example.com \
     -e TSIAM_ISSUER_AUDIENCES=sts.amazonaws.com,api://AzureADTokenExchange \
     -e TSIAM_PUBLISH_BUCKET='s3://oidc-example-com?region=us-east-1' \
     ghcr.io/<owner>/tsiam:latest
   ```

   The image runs as user 65532. A new named volume gets that owner by itself, but if you mount a host directory at `/var/lib/tsiam` instead, change its owner first: `sudo chown 65532:65532 DIRECTORY`.

4. Grant nodes the audiences they may request, in the Tailscale ACL policy:

   ```json
   {
     "grants": [
       {
         "src": ["tag:ci"],
         "dst": ["tag:tsiam"],
         "ip": ["tcp:443"],
         "app": {
           "github.com/pubisu/tsiam": [{ "audiences": ["sts.amazonaws.com"] }]
         }
       }
     ]
   }
   ```

5. From a node with the `tag:ci` tag, get a token:

   ```sh
   tsiam token --server tsiam --audience sts.amazonaws.com
   ```

## Configuration

The configuration is read with [viper](https://github.com/spf13/viper) from three sources, in this order of precedence:

1. **Flags of `tsiam serve`:** `--hostname`, `--state-dir`, `--funnel`, `--issuer-url`, `--log-level`, and `--log-format`.
2. **Environment variables:** `TSIAM_` plus the option's path in capitals, with dots as underscores. For example, `issuer.audiences` is `TSIAM_ISSUER_AUDIENCES`, and lists are comma-separated.
3. **A configuration file:** `tsiam.yaml`, `tsiam.toml`, or `tsiam.json`, from the current directory, `~/.config/tsiam`, or `/etc/tsiam`. Pass `--config` or set `TSIAM_CONFIG` to use another file. The file is optional, and unknown options are an error.

[tsiam.example.yaml](tsiam.example.yaml) lists every option with its default. The ones you'll set most often:

| Option | Default | Description |
| --- | --- | --- |
| `issuer.audiences` | | Audiences tokens can be issued for (required) |
| `issuer.url` | `https://<node name>` | Public issuer URL; the `iss` claim |
| `issuer.ttl` | `5m` | Token lifetime, from 1m to 1h |
| `issuer.subject` | `node_id` | `sub` claim: `node_id`, `node_name`, or `grant` |
| `signing.algorithms` | `[RS256]` | One key per algorithm; the first is the default |
| `signing.bucket` | | Where private keys are stored (required); `mem://` keeps them in memory |
| `signing.encryption_key` | | Key that [encrypts stored keys](#encryption) (required, unless `signing.allow_unencrypted` is set) |
| `publish.bucket` | | Where the discovery document and JWKS are written |
| `tailscale.funnel` | `false` | Serve the discovery document and JWKS with Funnel |

`tsiam serve` logs warnings for settings that work but deserve attention, such as an issuer that relying parties can't reach.

## Access control

A node gets a token only if both are true:

1. The audience is in `issuer.audiences`.
2. One of the node's grants for the `github.com/pubisu/tsiam` app capability lists the audience. With `issuer.require_grant: false`, nodes without any such grant can request every audience in `issuer.audiences`.

A grant is an object with `audiences` and, optionally, `subject`, `caller`, `subject_claims`, `claims`, and `scopes`, for [workload authorization grants](#workload-authorization-grants). Grants with other fields are skipped and logged.

With `issuer.subject: grant`, the `sub` claim is the `subject` of the grants that allow the audience. That way, a group of nodes can share one identity at the relying party. If those grants set different subjects, the request is refused. Without a subject, `sub` is the node ID.

```json
"github.com/pubisu/tsiam": [{ "audiences": ["sts.amazonaws.com"], "subject": "ci-runners" }]
```

Subjects are limited to 127 bytes, the most Google Cloud accepts for `google.subject`.

### Claims from the caller

tsiam knows only the node that calls it. A program on the node can say more about the work a token is for, such as which job or which of its users, the way a GitHub Actions token names its repository and workflow. A grant's `caller` lists the claims the node may set. The request sets them in `claims`, and the token carries them in the `caller` claim (`issuer.caller_claim`), apart from the node's identity in the `tailscale` claim. tsiam doesn't check them: they're the caller's word, which tsiam signs. A request with a claim that no grant for the audience allows is refused.

`subject_claims` adds some of them to `sub`, in its order, as `:name:value` for each that the request sets, as GitHub Actions does with its subject claims. Relying parties can then match one caller's tokens by a subject prefix, and a part of its work by the whole subject:

```json
"github.com/pubisu/tsiam": [{
  "audiences": ["https://api.example.com"],
  "subject": "agentd",
  "caller": ["agent", "run"],
  "subject_claims": ["agent"]
}]
```

With `issuer.subject: grant`, a request with the claims `{"agent": "researcher", "run": "42"}` gets the subject `agentd:agent:researcher`, and one without them `agentd`. Grants for the same audience must agree on `subject_claims`. A grant allows at most 16 caller claims, and a request sets at most 16. Names are 1 to 64 letters, digits, `_`, `-`, or `.`, and values 1 to 256 bytes without control characters; the values of subject claims can't contain `:`.

A grant's `claims` lists those that are also set as claims of the token itself, next to `sub`, for relying parties whose rules read only a token's top level, such as ToolHive's. One rule there can then admit a group of callers, where `sub` names just one:

```json
"github.com/pubisu/tsiam": [{
  "audiences": ["https://auth.example.com"],
  "subject": "agentd",
  "caller": ["agent_id", "team"],
  "subject_claims": ["agent_id"],
  "claims": ["team"]
}]
```

A request with the claims `{"agent_id": "0193e7a0", "team": "data"}` gets a token with `"team": "data"` next to `sub`, and both claims in `caller` as before. A claim the request doesn't set is left out.

They're still the caller's word: a node whose grant lists `team` can say it's in any team, so a relying party's rule on `team` trusts every such node. Where that's too much, match on `sub` too, or give nodes different `subject`s. Each name must be in the grant's `caller` too, and can't be one that relying parties take as the issuer's word, such as `sub`, `scope`, `email`, or `tenant`, or one of `issuer.claim` and `issuer.caller_claim`.

#### Upgrading to v0.2.0

v0.2.0 changes what a grant's `claims` means: before it, `claims` was what `caller` is now, and there was no way to set claims at the top level. Each version skips and logs the other's grants, so its nodes get no token from them, rather than a token with other claims. To upgrade without a gap, list both until tsiam is upgraded, then remove the first:

```json
"github.com/pubisu/tsiam": [
  { "audiences": ["https://api.example.com"], "subject": "agentd", "claims": ["agent", "run"], "subject_claims": ["agent"] },
  { "audiences": ["https://api.example.com"], "subject": "agentd", "caller": ["agent", "run"], "subject_claims": ["agent"] }
]
```

Grants without `claims` need no change, and neither do token requests, which still set `claims`.

## Getting tokens

`tsiam token` runs on the node that needs the token, and talks to tsiam over the tailnet:

```sh
# Print a token
tsiam token --server tsiam --audience sts.amazonaws.com

# Keep a token file fresh, for SDKs that read one
tsiam token --server tsiam --audience sts.amazonaws.com --output /run/tsiam/aws.jwt --refresh
```

With `--refresh`, it replaces the file at half the token's lifetime, so the file always holds a valid token. `--lifetime` asks for a shorter token. Every flag can also be set as an environment variable, such as `TSIAM_TOKEN_SERVER` or `TSIAM_TOKEN_AUDIENCE`.

Any HTTP client works too. Send a POST with a JSON body:

```sh
curl -fsS https://tsiam.example.ts.net/v1/token \
  -H 'Content-Type: application/json' \
  -d '{"audience":"sts.amazonaws.com"}'
```

```json
{
  "token": "eyJhbGciOiJSUzI1NiIs...",
  "algorithm": "RS256",
  "audience": "sts.amazonaws.com",
  "subject": "nABC123CNTRL",
  "issued_at": "2026-12-16T12:00:00Z",
  "expires_at": "2026-12-16T12:05:00Z"
}
```

The request has these fields. Only `audience` is required:

| Field | Description |
| --- | --- |
| `audience` | Audience of the token, the `aud` claim |
| `algorithm` | One of `signing.algorithms`; the first by default |
| `lifetime_seconds` | Lifetime, at least 60; tokens never live longer than `issuer.ttl` |
| `claims` | An object of string claims for the `caller` claim, as the node's grants allow; the response repeats them |
| `profile` | `wag` for a [workload authorization grant](#workload-authorization-grants); the response repeats it |
| `nickname` | A `wag` token's name to show, at most 64 characters |
| `scope` | The scopes a `wag` token asserts, separated by single spaces, as the node's grants allow; the response repeats it |

`tsiam token` sets claims with `--claim name=value`, once for each.

Clients that can only send GET requests, such as Google Cloud's URL-sourced credentials, can pass the same fields as query parameters, except `claims` and `nickname`. They must also send the header `Tsiam-Request: true`:

```sh
curl -fsS -H 'Tsiam-Request: true' 'https://tsiam.example.ts.net/v1/token?audience=sts.amazonaws.com&lifetime_seconds=120'
```

Web pages can't get tokens: they can only send a JSON body or a custom header after a CORS preflight, which tsiam never answers. Requests with browser headers (`Origin`, `Sec-Fetch-*`) are refused too.

The response always has the actual expiry in `expires_at`, which can be earlier than requested.

### From Go

The [`client`](client) package gets tokens for Go programs on the node. `tsiam token` uses it too.

```go
import "github.com/pubisu/tsiam/client"

c := &client.Client{Server: "tsiam"} // with tsnet, HTTP: srv.HTTPClient()
tok, err := c.Token(ctx, client.Request{Audience: "sts.amazonaws.com"})
```

- `c.Fresh(req)` returns a function that gets a new token, as the `client.Request` asks, on every call. Give it to SDKs that exchange tokens for their own credentials, such as Anthropic's `option.WithFederationTokenProvider`, or OpenAI's subject token providers: Anthropic accepts each token only once.
- `c.Cached(req)` keeps a token until a minute before it expires, and `client.Transport` sends it as the bearer token of every request, for APIs that check tsiam's tokens themselves. The transport takes any `client.TokenSource`, such as one that picks a token by the request's context.
- A request with `Profile: client.ProfileWAG` asks for a [workload authorization grant](#workload-authorization-grants), with a `Nickname` if it has one. Exchange each for an access token once, with `c.Fresh(req)`, and keep the access token instead.

Refusals are `*client.Error`, with the problem's status, name, title, and detail.

### Checking tokens in Go

The [`verify`](verify) package checks tsiam's tokens, for relying parties written in Go: an API that takes them as bearer tokens, or an authorization server that takes [workload authorization grants](#workload-authorization-grants).

```go
import "github.com/pubisu/tsiam/verify"

// One for each audience, for the whole program
v := &verify.Verifier{Issuer: "https://oidc.example.com", Audience: "https://api.example.com"}

tok, err := v.Verify(ctx, raw)
switch {
case errors.Is(err, verify.ErrInvalid):     // 401: the error says which check failed
case errors.Is(err, verify.ErrUnavailable): // 503: tsiam's keys can't be fetched
}
```

- It checks the signature, with the algorithm that tsiam published for the key, and `typ`, `iss`, `aud`, `sub`, `jti`, `iat`, `nbf`, and `exp`, with a minute of `Leeway` for clock skew. It refuses tokens that live longer than tsiam lets them: an hour, or five minutes for a grant.
- `Profile: verify.ProfileWAG` takes workload authorization grants, and nothing else. Without it, they're refused.
- `Issuer` is `issuer.url`. Set `Claim` and `CallerClaim` if tsiam's `issuer.claim` and `issuer.caller_claim` aren't the defaults. If only the tailnet reaches the issuer, and the program is its own node, set `HTTP` to its `tsnet.Server`'s `HTTPClient()`.
- `v.Ours(raw)` says whether a token names this issuer, without checking it, for servers that take other tokens too.

**What a caller may do is up to you.** A valid token only says who calls: decide which `Subject`, `Node.Tags`, or `Caller` claims to accept. On the tailnet, you can also compare `Node.ID` with the node ID that Tailscale's WhoIs gives for the connection, to accept a token only from the node it was issued to. The same token passes until it expires, so if each may be used only once, keep track of its `ID`.

**Keys** come from the discovery document and JWKS at the issuer's URL. The first token fetches them, and they're fetched again after an hour, or when a token names an unknown key, but then at most once a minute. A key that tsiam no longer publishes is dropped at the next fetch.

**While tsiam can't be reached**, tokens signed with keys already fetched still pass. A token signed with any other key gets `ErrUnavailable` (503), as it may be a new key of tsiam's, until the keys can be fetched again: within a minute of tsiam answering.

### Token contents

```jsonc
{
  "iss": "https://oidc.example.com",
  "sub": "nABC123CNTRL",            // see issuer.subject
  "aud": "sts.amazonaws.com",       // always a single string
  "iat": 1797422400,
  "nbf": 1797422400,
  "exp": 1797422700,
  "jti": "Yb3h0Ry1oQ...",
  "tailscale": {                    // see issuer.claim
    "node_id": "nABC123CNTRL",
    "node_name": "runner-1.example.ts.net",
    "host": "runner-1",
    "tailnet": "example.ts.net",
    "addresses": ["100.64.0.5", "fd7a:115c:a1e0::5"],
    "tags": ["tag:ci"],             // or "user" for untagged nodes
    "grants": []                    // with issuer.include_grants
  },
  "caller": {                       // see issuer.caller_claim; only with claims
    "job": "nightly-build"          // as the request set them, which the grants allow
  }
}
```

Every relying party that gets a token can read these claims. Set `issuer.include_addresses: false` to leave out `addresses`, and `issuer.include_user: false` to leave out `user`, the login name of an untagged node's user.

A token never outlives the Tailscale key of the node it was issued to.

### Workload authorization grants

A workload authorization grant, or WAG ([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/)), is a token an agent presents to a service's authorization server, for an access token of its own: the service knows which agent calls, gives it only what that agent may have, and can cut one agent off without the others. tsiam is then the agents' Workload Identity Provider. The draft is an individual one, and may change.

Ask for one with `"profile": "wag"`, its audience the authorization server's issuer: an `https://` URL without credentials, a query, or a fragment, granted as any audience is. tsiam signs the same token as for any relying party, with the typ header `oauth-wag+jwt`, which an authorization server requires, and which a relying party that expects an ID token refuses, so the one token can't serve as the other. A `nickname` names the agent for people to read; the draft forbids authorizing by it. A WAG lives five minutes at most, whatever `issuer.ttl` is, or less if the request asks: the draft wants grants short-lived, and an authorization server may give access tokens as long.

```jsonc
// header: {"alg": "RS256", "kid": "...", "typ": "oauth-wag+jwt"}
{
  "iss": "https://oidc.example.com",
  "sub": "agentd:agent_id:0193e7a0", // the agent, for good
  "aud": "https://auth.example.com", // the authorization server's issuer
  "iat": 1797422400,
  "nbf": 1797422400,
  "exp": 1797422700,                 // five minutes at most
  "jti": "Yb3h0Ry1oQ...",
  "nickname": "Researcher",
  "scope": "metrics:read",           // as the grants allow
  "tailscale": { "...": "..." },     // as for any token
  "caller": { "agent_id": "0193e7a0" }
}
```

An authorization server takes a subject it hasn't seen as a new agent, and one it has as the same, so a WAG's `sub` must never name another agent. With `issuer.subject: node_name`, which a new node can take, tsiam refuses WAGs (`unstable-subject`); node IDs, and a grant's subject, are kept. A program that runs several agents, such as agentd, names each with a subject claim whose values it never reuses, such as the agent's ID rather than its name:

```json
"github.com/pubisu/tsiam": [{
  "audiences": ["https://auth.example.com"],
  "subject": "agentd",
  "caller": ["agent_id", "run"],
  "subject_claims": ["agent_id"]
}]
```

A WAG can assert what the agent may do, in its `scope` claim: scopes separated by single spaces, which the authorization server weighs under its own policy, and may cut down. They're the caller's word, as claims are, so a grant's `scopes` lists those the node may assert, and a request with another is refused (`scope-not-granted`):

```json
"github.com/pubisu/tsiam": [{
  "audiences": ["https://auth.example.com"],
  "subject": "agentd",
  "caller": ["agent_id", "agent"],
  "subject_claims": ["agent_id"],
  "scopes": ["metrics:read", "logs:read"]
}]
```

A grant allows at most 32 scopes, and a request asserts at most 32, each 1 to 128 printable characters without spaces, `"`, or `\`, as OAuth's scope tokens are.

The agent then sends the WAG to the authorization server's token endpoint, as RFC 7523's jwt-bearer grant:

```sh
curl -fsS https://auth.example.com/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d assertion="$(tsiam token --server tsiam --audience https://auth.example.com --profile wag --nickname Researcher --claim agent_id=0193e7a0)" \
  -d resource=https://mcp.example.com
```

The authorization server trusts tsiam as a Workload Identity Provider: its administrator registers `issuer.url`, and the server finds the keys in the discovery document's `jwks_uri`, so publish them or use Funnel, as for any relying party; a server that takes a JWK Set pasted in takes the output of `tsiam jwks`. The draft leaves open whether a server refuses a `jti` it has seen, and the grant is a bearer token: it lives five minutes at most, and an agent asks for a new one for each exchange.

### Errors

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details (`application/problem+json`), with a `type` of `urn:tsiam:problem:<name>`:

| Status | Name | Meaning |
| --- | --- | --- |
| 400 | `invalid-request`, `missing-audience`, `invalid-audience` | The body isn't a valid token request, or a `wag` token's audience isn't an `https://` issuer URL |
| 400 | `invalid-profile` | The profile isn't `wag` |
| 400 | `invalid-nickname` | A nickname without the `wag` profile, longer than 64 characters, or with control characters |
| 400 | `invalid-scope` | A scope without the `wag` profile, or one that isn't scope tokens separated by single spaces |
| 400 | `unknown-algorithm` | No key for the requested algorithm |
| 400 | `invalid-lifetime` | `lifetime_seconds` isn't a whole number of seconds, at least 60 |
| 400 | `missing-request-header` | A GET request doesn't have `Tsiam-Request: true` |
| 400 | `invalid-claims` | Too many claims, or a name or value that isn't allowed |
| 403 | `browser-request` | The request came from a web browser |
| 403 | `unknown-node`, `foreign-node` | The caller isn't a node of this tailnet |
| 403 | `expired-node-key`, `restricted-node` | The node's key has expired, or the node is restricted |
| 403 | `audience-not-configured` | The audience isn't in `issuer.audiences` |
| 403 | `audience-not-granted` | The node's grants don't allow the audience |
| 403 | `ambiguous-subject` | The grants that allow the audience set different subjects, or subject claims |
| 403 | `claim-not-granted` | The node's grants for the audience don't allow a claim the request sets |
| 403 | `unstable-subject` | A `wag` token, with `issuer.subject: node_name`, which a new node can take |
| 403 | `scope-not-granted` | The node's grants for the audience don't allow a scope the request asserts |
| 405 | `method-not-allowed` | A HEAD request to the token endpoint |
| 413, 415 | `body-too-large`, `unsupported-media-type` | The body is over 8 KiB, or isn't JSON |
| 429 | `rate-limited` | The node made more than `issuer.rate_limit` requests in a minute |

## Endpoints

| Endpoint | Reachable from | Description |
| --- | --- | --- |
| `POST /v1/token` | Tailnet | Issues tokens, with a JSON body |
| `GET /v1/token` | Tailnet | Issues tokens, with query parameters and `Tsiam-Request: true` |
| `GET /.well-known/openid-configuration` | Tailnet, Funnel | Discovery document |
| `GET /.well-known/jwks.json` | Tailnet, Funnel | Public signing keys |
| `GET /health` | Tailnet | Answers `ok` |

## Making the keys available

Relying parties outside the tailnet need the discovery document and JWKS. Publish them to a bucket if you can: tsiam then stays reachable only from the tailnet, and a flood of requests hits the static host instead of the node that issues tokens.

### Publish to a bucket (recommended)

Set `issuer.url` to the public HTTPS URL of a static host, and `publish.bucket` to the bucket it serves. At every start, tsiam writes `.well-known/openid-configuration` and `.well-known/jwks.json` to the bucket, under the issuer URL's path. Change that with `publish.prefix`.

| Host | `issuer.url` | `publish.bucket` |
| --- | --- | --- |
| [Cloudflare R2](#cloudflare-r2) (recommended) | `https://oidc.example.com` | `s3://BUCKET?endpoint=https://ACCOUNT_ID.r2.cloudflarestorage.com&region=auto`, with the checksum options below |
| Amazon S3 with CloudFront | `https://oidc.example.com` | `s3://BUCKET?region=REGION` |
| Amazon S3, public objects | `https://BUCKET.s3.REGION.amazonaws.com` | `s3://BUCKET?region=REGION` |
| Google Cloud Storage | `https://storage.googleapis.com/BUCKET` | `gs://BUCKET`, with `publish.prefix: /` |
| Azure static website | `https://ACCOUNT.z13.web.core.windows.net` | `azblob://$web?storage_account=ACCOUNT` |
| Any web server | `https://oidc.example.com` | `file:///var/www/oidc` |

The host must serve the files over HTTPS with a certificate from a public certificate authority. tsiam only writes the objects: make them readable with the bucket's policy or the CDN's settings.

When the keys change, the published JWKS keeps each earlier public key for `issuer.ttl` plus a minute, so tokens signed just before a restart still verify. Its `exp` member says when that ends, and more restarts don't extend it. To remove a stolen key at once, [revoke it](#replacing-keys).

#### Cloudflare R2

[R2](https://developers.cloudflare.com/r2/) behind your own domain on Cloudflare is the recommended host: Cloudflare's [DDoS protection](https://developers.cloudflare.com/ddos-protection/about/) is unmetered on every plan, and R2 [doesn't charge for egress](https://developers.cloudflare.com/r2/pricing/).

1. Create a bucket, and connect a [custom domain](https://developers.cloudflare.com/r2/buckets/public-buckets/#custom-domains) to it. Don't use its `r2.dev` address: it's rate-limited, and has no cache.
2. Create an [R2 API token](https://developers.cloudflare.com/r2/api/tokens/) with the **Object Read & Write** permission, for that bucket only. Pass its keys to tsiam as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.
3. Configure tsiam. The checksum options leave out S3 headers that R2 doesn't document support for:

   ```yaml
   issuer:
     url: https://oidc.example.com
   publish:
     bucket: s3://BUCKET?endpoint=https://ACCOUNT_ID.r2.cloudflarestorage.com&region=auto&request_checksum_calculation=when_required&response_checksum_validation=when_required
   ```

4. Add a [cache rule](https://developers.cloudflare.com/cache/how-to/cache-rules/) that makes `/.well-known/*` on that domain eligible for cache, because Cloudflare [doesn't cache JSON by default](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/#default-cached-file-extensions). Keep its edge TTL on the `Cache-Control` header: tsiam sets one minute for the JWKS, so that relying parties soon see new keys.
5. Leave [Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/) off for the domain. It can challenge the relying parties' requests, and can't be skipped for some paths only.

### Tailscale Funnel

Set `tailscale.funnel: true`, and leave `issuer.url` empty. The discovery document and JWKS are then public at `https://tsiam.example.ts.net`. Funnel must be [enabled for the node](https://tailscale.com/kb/1223/funnel) in the ACL policy.

**Funnel exposes tsiam to denial-of-service attacks**, so prefer a bucket in production. Tailscale's relays hide the node's IP address, but they pass every connection on to tsiam, in the same process that issues tokens. tsiam allows each client address 10 requests a second, and can only refuse the rest after a TLS handshake. That stops a single noisy client, but not a flood from many addresses, which slows down token requests from the tailnet too. Funnel's bandwidth is also [limited, and can't be raised](https://tailscale.com/docs/features/tailscale-funnel#requirements-and-limitations).

Moving from Funnel to a bucket later changes the issuer URL, and so the `iss` claim: every relying party then has to be set up again.

### Upload the keys

`tsiam jwks` prints the JWKS, creating the keys if they don't exist yet. Google Cloud, OpenAI, and Anthropic accept an uploaded key set. Upload it again whenever the keys change. AWS and Microsoft Entra ID always fetch the keys from the issuer.

## Relying parties

Run `tsiam token --refresh` on the node to keep a token file fresh, then point the SDK at it. These examples use `issuer.url: https://oidc.example.com` and the default `sub`, the node ID.

### AWS

1. Create an IAM OIDC identity provider with the issuer URL and the audience `sts.amazonaws.com`:

   ```sh
   aws iam create-open-id-connect-provider --url https://oidc.example.com --client-id-list sts.amazonaws.com
   ```

2. Create a role that trusts it, with conditions on the audience and subject:

   ```json
   {
     "Effect": "Allow",
     "Principal": { "Federated": "arn:aws:iam::ACCOUNT:oidc-provider/oidc.example.com" },
     "Action": "sts:AssumeRoleWithWebIdentity",
     "Condition": {
       "StringEquals": {
         "oidc.example.com:aud": "sts.amazonaws.com",
         "oidc.example.com:sub": "nABC123CNTRL"
       }
     }
   }
   ```

3. On the node:

   ```sh
   tsiam token --server tsiam --audience sts.amazonaws.com -o /run/tsiam/aws.jwt --refresh &
   export AWS_ROLE_ARN=arn:aws:iam::ACCOUNT:role/ROLE
   export AWS_WEB_IDENTITY_TOKEN_FILE=/run/tsiam/aws.jwt
   ```

AWS fetches the keys from the issuer, so publish them or use Funnel.

### Microsoft Entra ID

1. Add a federated identity credential to an app registration or a user-assigned managed identity. Its subject must match `sub` exactly:

   ```sh
   az identity federated-credential create --name tsiam-runner-1 \
     --identity-name IDENTITY --resource-group GROUP \
     --issuer https://oidc.example.com --subject nABC123CNTRL \
     --audiences api://AzureADTokenExchange
   ```

2. On the node:

   ```sh
   tsiam token --server tsiam --audience api://AzureADTokenExchange -o /run/tsiam/azure.jwt --refresh &
   export AZURE_CLIENT_ID=CLIENT_ID AZURE_TENANT_ID=TENANT_ID
   export AZURE_FEDERATED_TOKEN_FILE=/run/tsiam/azure.jwt
   ```

Entra ID only supports RS256, so keep it in `signing.algorithms`. It fetches the keys from the issuer, so publish them or use Funnel.

### Google Cloud

1. Create a workload identity pool provider. Add `--jwk-json-path` with the output of `tsiam jwks` if the issuer isn't public:

   ```sh
   gcloud iam workload-identity-pools providers create-oidc tsiam \
     --location=global --workload-identity-pool=POOL \
     --issuer-uri=https://oidc.example.com \
     --attribute-mapping='google.subject=assertion.sub,attribute.tailnet=assertion.tailscale.tailnet'
   ```

2. Add `https://iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/tsiam` to `issuer.audiences`. It's the provider's default audience.

3. Create a credential configuration that gets tokens from tsiam directly. Google's client libraries then call tsiam whenever they need a token, so no token file or `tsiam token` process is needed:

   ```sh
   gcloud iam workload-identity-pools create-cred-config \
     projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/tsiam \
     --credential-source-url='https://tsiam.example.ts.net/v1/token?audience=https%3A%2F%2Fiam.googleapis.com%2Fprojects%2FNUMBER%2Flocations%2Fglobal%2FworkloadIdentityPools%2FPOOL%2Fproviders%2Ftsiam' \
     --credential-source-headers=Tsiam-Request=true \
     --credential-source-type=json --credential-source-field-name=token \
     --output-file=gcp-credentials.json
   export GOOGLE_APPLICATION_CREDENTIALS=gcp-credentials.json
   ```

   Or read a token file that `tsiam token --refresh` keeps fresh, with `--credential-source-file=/run/tsiam/gcp.jwt`.

### OpenAI

1. In the OpenAI organization settings, create a Workload Identity Provider with the issuer URL and an audience, such as `https://api.openai.com/v1`. Use discovery, or upload the output of `tsiam jwks`.
2. Map the provider to a project service account, matching on `sub`.
3. Add the audience to `issuer.audiences`. On the node, run `tsiam token --audience https://api.openai.com/v1 -o /run/tsiam/openai.jwt --refresh`, and give the SDK a workload identity provider that reads the file. Pass it the IDs from `OPENAI_IDENTITY_PROVIDER_ID` and `OPENAI_SERVICE_ACCOUNT_ID`.

### Anthropic

1. In the Claude Console, under **Settings → Workload identity**, connect a workload with **Custom OIDC**. Set the issuer URL exactly as `issuer.url`, without a trailing slash. Use discovery, or paste the output of `tsiam jwks`.
2. Create a federation rule that matches the subject and the audience `https://api.anthropic.com`, for a service account.
3. On the node:

   ```sh
   tsiam token --server tsiam --audience https://api.anthropic.com -o /run/tsiam/anthropic.jwt --refresh &
   export ANTHROPIC_IDENTITY_TOKEN_FILE=/run/tsiam/anthropic.jwt
   export ANTHROPIC_FEDERATION_RULE_ID=fdrl_... ANTHROPIC_ORGANIZATION_ID=ORG_ID
   ```

Anthropic accepts each token only once, because every tsiam token has a unique `jti`. The SDK rereads the file for each exchange, and `--refresh` keeps a new token there. Anthropic also rejects tokens that live longer than an hour, which is `issuer.ttl`'s limit.

## Signing keys

tsiam keeps one private key per algorithm in `signing.algorithms`, in the `signing.bucket` [gocloud.dev bucket](https://gocloud.dev/howto/blob/). Keys are created at the first start, and loaded afterwards. Objects are named after the algorithm, such as `rs256.key`.

| Algorithms | Key | Documented as accepted by |
| --- | --- | --- |
| `RS256` (default) | RSA, `signing.rsa_bits` bits (3072) | AWS, Microsoft Entra ID, Google Cloud, Anthropic |
| `RS384`, `RS512` | RSA | AWS, Anthropic |
| `PS256`, `PS384`, `PS512` | RSA | Anthropic |
| `ES256` | ECDSA P-256 | AWS, Google Cloud, Anthropic |
| `ES384`, `ES512` | ECDSA P-384, P-521 | AWS, Anthropic |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | ML-DSA (`AKP` JWK) | Relying parties that support draft-ietf-cose-dilithium |

OpenAI doesn't publish its list of algorithms, but its own guides use RS256, RS512, ES256, and ES384 tokens.

ML-DSA keys appear in the JWKS, and relying parties that don't support them may reject the whole key set.

With `signing.bucket: mem://`, keys never leave memory, and every start creates new ones. Combine it with `publish.bucket`, so relying parties get the new public keys. Run a single instance, because each instance would have its own keys.

### Encryption

`signing.encryption_key` encrypts keys before they're stored. tsiam doesn't start without it, unless the keys are in memory or `signing.allow_unencrypted` is `true`.

| Key | `signing.encryption_key` |
| --- | --- |
| Created with `tsiam keygen`, in a file | `hpke:///etc/tsiam/encryption.key` |
| Created with `tsiam keygen`, in an environment variable | `hpke://env/HPKE_KEY` |
| [AWS KMS](https://gocloud.dev/howto/secrets/#aws) | `awskms:///alias/tsiam?region=us-east-1` |
| [Google Cloud KMS](https://gocloud.dev/howto/secrets/#gcp) | `gcpkms://projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY` |

`tsiam keygen` keys use HPKE with ML-KEM. With a KMS, the encryption key never leaves the service. tsiam needs permission to encrypt and decrypt with it, and finds its credentials as the cloud's own tools do.

tsiam doesn't re-encrypt keys. To start encrypting stored keys, or to change the encryption key, [replace the signing keys](#replacing-keys) too.

### Replacing keys

To rotate a key, delete its object, such as `rs256.key`, and restart tsiam. It creates a new key, and `publish.bucket` keeps the earlier public key until its last tokens have expired. If relying parties have an uploaded JWKS, upload the new one.

If a key may have been stolen, revoke it too, or its tokens stay valid for up to `issuer.ttl` plus a minute:

1. Find the key's ID: tsiam logs it as `kid` when it loads the key.
2. Add the ID to `signing.revoked_keys`.
3. Delete the key's object, and restart tsiam. It logs `Removed revoked keys from the published JWKS`.

Relying parties accept the stolen key until they fetch the JWKS again. tsiam allows caches to keep the published one for a minute, but relying parties can keep their own copy for longer. If they have an uploaded JWKS, upload the new one at once.

## Observability

Logs go to stdout: text on a terminal, JSON otherwise (`log.format`). Every token issued is logged with its `jti`, node, audience, subject, and signing key (`kid`), at the `info` level, so `log.level: warn` leaves them out. Every request is logged with the caller's address (`request.ip`, and `funnelClient` through Funnel), and a refused one with the [name of the error](#errors) in `problem`. Requests to `/health` are left out, unless `log.health_checks` is set. All the entries about one request have the same `trace_id`.

The Tailscale node inside tsiam also uploads its own logs to Tailscale, which don't include tsiam's. Turn that off with `tailscale.upload_logs: false`. Tailscale can't give support for such a node, and a tailnet with [network flow logs](https://tailscale.com/kb/1219/network-flow-logs) refuses to connect it.

OpenTelemetry exports nothing by default. To export to a collector, set `OTEL_EXPORTER_OTLP_ENDPOINT`, and `OTEL_LOGS_EXPORTER`, `OTEL_METRICS_EXPORTER`, or `OTEL_TRACES_EXPORTER` to `otlp` for each kind to send. tsiam logs failed exports, to stdout only.

- The `tsiam.tokens.issued` counter has `audience` and `algorithm` attributes, `profile` for a workload authorization grant, and `node` with `metrics.node_attribute`.
- `http.server.request.duration` has the route and status of every request, so it counts the refused ones too.
- Traces have the status of a failed call, but not its error message, because a KMS quotes the key's name in it. The logs have the error, without the name.

## US federal use

tsiam isn't certified or authorized for federal use. This is what helps in a system that has to follow FIPS 140-3 and NIST SP 800-53, and what doesn't.

**Tailscale is the main limit.** Tailscale [isn't FedRAMP authorized, and doesn't use a FIPS-validated module](https://tailscale.com/docs/reference/tailscale-fedramp-fips140). tsiam's own TLS protects tokens inside the tailnet's encryption, but Tailscale alone says which node is calling. No tsiam setting changes that, so whoever authorizes the system has to accept it.

**Cryptography.** After `v0.1.1`, the images, the release binaries, and `make build` use the [Go Cryptographic Module v1.26.0](https://go.dev/doc/security/fips140) in FIPS 140-3 mode. It has [CMVP certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581), which lists the platforms it was tested on. `tsiam version` prints the module in use, and `serve` logs it as `fips140`. In this mode, clients that only support X25519 key exchange can't connect. `go install` builds without the module, and `GODEBUG=fips140=only` doesn't work, because the bucket library checks uploads with MD5.

**Configuration.** Start from these options:

```yaml
tailscale:
  upload_logs: false       # keep the node's logs out of Tailscale's cloud
issuer:
  include_addresses: false # tokens carry no more about the node than they need
  include_user: false
signing:
  encryption_key: awskms:///alias/tsiam?region=us-gov-west-1
log:
  format: json
```

- Set `AWS_USE_FIPS_ENDPOINT=true` to reach AWS KMS and S3 through their [FIPS endpoints](https://docs.aws.amazon.com/sdkref/latest/guide/feature-endpoints.html).
- Use services that your authorization covers for `signing.bucket`, `publish.bucket`, and the host at `issuer.url`. Don't use Funnel: its traffic passes through Tailscale's relays.
- Collect tsiam's logs, and keep them as long as your policy says. tsiam doesn't store them.
- Decide how often to [rotate the signing keys](#replacing-keys). tsiam doesn't do it on a schedule.

**Post-quantum signatures.** NIST [deprecates RSA and ECDSA signatures after 2030, and disallows them after 2035](https://csrc.nist.gov/pubs/ir/8547/final), with earlier dates for some high-impact systems. tsiam can sign with ML-DSA, its replacement, once your relying parties accept it.

## Development

Requires Go 1.27. `make` builds and tests in FIPS 140-3 mode; `GOFIPS140=off make test` turns that off. To report a vulnerability, see [SECURITY.md](SECURITY.md).

```sh
make test         # unit tests
make test-race    # with the race detector
make lint         # golangci-lint
make build        # binary in .bin/
```

The repository has a [dev container](.devcontainer/devcontainer.json), with the Go release that `go.mod` asks for, the version of golangci-lint that CI uses, and a debugger. In VS Code, install the Dev Containers extension, and run *Dev Containers: Reopen in Container*. It has no Docker inside, so run `make docker` outside it.

| Path | Contents |
| --- | --- |
| `client/` | Go client for the token API (public package) |
| `verify/` | Checks tokens, for relying parties written in Go (public package) |
| `cmd/` | Commands (cobra): `serve`, `jwks`, `token`, `keygen`, `version` |
| `internal/config/` | Configuration (viper) |
| `internal/signing/` | Keys, signing methods, token issuer, JWKS |
| `internal/oidc/` | Discovery document |
| `internal/publish/` | Writing the documents to a bucket |
| `internal/keystore/` | Private keys in gocloud.dev buckets |
| `internal/hpkekeeper/` | gocloud.dev secrets driver for HPKE |
| `internal/authz/` | Tailscale ACL grants |
| `internal/tailnet/` | Tailscale node, caller identity, Funnel |
| `internal/server/` | HTTP API |
| `internal/telemetry/` | Logs, metrics, traces |
