package server

import "net/http"

// Every problem's type is this and its name
const problemPrefix = "urn:tsiam:problem:"

// problem is an error response in the format of RFC 9457
type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// withDetail returns a copy of the problem with more information for the caller
func (p problem) withDetail(detail string) problem {
	p.Detail = detail
	return p
}

func newProblem(status int, slug string, title string) problem {
	return problem{Type: problemPrefix + slug, Title: title, Status: status}
}

var (
	probInternal          = newProblem(http.StatusInternalServerError, "internal-error", "Something went wrong on the server")
	probWrongHost         = newProblem(http.StatusMisdirectedRequest, "wrong-host", "This server doesn't answer for the requested host name")
	probBrowser           = newProblem(http.StatusForbidden, "browser-request", "Tokens can't be requested from a web browser")
	probMediaType         = newProblem(http.StatusUnsupportedMediaType, "unsupported-media-type", "Send a JSON body with Content-Type: application/json")
	probBodyTooLarge      = newProblem(http.StatusRequestEntityTooLarge, "body-too-large", "The request body is too large")
	probInvalidRequest    = newProblem(http.StatusBadRequest, "invalid-request", "The request body isn't a valid token request")
	probMissingAudience   = newProblem(http.StatusBadRequest, "missing-audience", "The request needs an audience")
	probInvalidAudience   = newProblem(http.StatusBadRequest, "invalid-audience", "The audience is too long or has control characters")
	probUnknownAlgorithm  = newProblem(http.StatusBadRequest, "unknown-algorithm", "The issuer has no key for the requested algorithm")
	probInvalidLifetime   = newProblem(http.StatusBadRequest, "invalid-lifetime", "lifetime_seconds must be a whole number of seconds, at least 60")
	probMissingHeader     = newProblem(http.StatusBadRequest, "missing-request-header", "GET token requests need the header Tsiam-Request: true")
	probMethodNotAllowed  = newProblem(http.StatusMethodNotAllowed, "method-not-allowed", "Use GET or POST to request a token")
	probUnknownNode       = newProblem(http.StatusForbidden, "unknown-node", "The calling Tailscale node couldn't be identified")
	probForeignNode       = newProblem(http.StatusForbidden, "foreign-node", "Only nodes that belong to this tailnet can get tokens")
	probExpiredKey        = newProblem(http.StatusForbidden, "expired-node-key", "The calling node's Tailscale key has expired")
	probRestrictedNode    = newProblem(http.StatusForbidden, "restricted-node", "The calling node is restricted in the tailnet")
	probAudienceUnknown   = newProblem(http.StatusForbidden, "audience-not-configured", "The audience isn't in issuer.audiences")
	probAudienceNotGrant  = newProblem(http.StatusForbidden, "audience-not-granted", "The node's ACL grants don't allow the audience")
	probAmbiguousSubject  = newProblem(http.StatusForbidden, "ambiguous-subject", "The ACL grants that allow the audience set different subjects")
	probInvalidClaims     = newProblem(http.StatusBadRequest, "invalid-claims", "The request sets too many claims, or a claim's name or value isn't allowed")
	probClaimNotGranted   = newProblem(http.StatusForbidden, "claim-not-granted", "The node's ACL grants don't allow a claim the request sets")
	probInvalidProfile    = newProblem(http.StatusBadRequest, "invalid-profile", "The profile isn't one tsiam issues: leave it out, or ask for wag")
	probInvalidNickname   = newProblem(http.StatusBadRequest, "invalid-nickname", "A nickname is for wag tokens, 1 to 64 characters without control characters")
	probInvalidScope      = newProblem(http.StatusBadRequest, "invalid-scope", "A scope is for wag tokens: scope tokens separated by single spaces")
	probScopeNotGranted   = newProblem(http.StatusForbidden, "scope-not-granted", "The node's ACL grants don't allow a scope the request asserts")
	probUnstableSubject   = newProblem(http.StatusForbidden, "unstable-subject", "A wag token's subject must never name another agent, and issuer.subject is node_name, which a new node can take")
	probRateLimited       = newProblem(http.StatusTooManyRequests, "rate-limited", "Too many requests; try again later")
	probTrailingJSONValue = probInvalidRequest.withDetail("The body has data after the JSON object")
)
