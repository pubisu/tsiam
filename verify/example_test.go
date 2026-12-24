package verify_test

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/pubisu/tsiam/verify"
)

// An API that takes tsiam's tokens as bearer tokens, from the nodes tagged
// tag:ci. One Verifier serves every request.
func Example() {
	verifier := &verify.Verifier{
		Issuer:   "https://oidc.example.com",
		Audience: "https://api.example.com",
	}
	http.HandleFunc("GET /builds", func(w http.ResponseWriter, r *http.Request) {
		raw, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !found {
			http.Error(w, "a bearer token is required", http.StatusUnauthorized)
			return
		}
		token, err := verifier.Verify(r.Context(), raw)
		switch {
		case errors.Is(err, verify.ErrInvalid):
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		case errors.Is(err, verify.ErrUnavailable):
			log.Print(err)
			http.Error(w, "tokens can't be checked right now", http.StatusServiceUnavailable)
			return
		case err != nil:
			log.Print(err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// The token says who calls; the API decides what they may do
		if !slices.Contains(token.Node.Tags, "tag:ci") {
			http.Error(w, "only CI nodes can read builds", http.StatusForbidden)
			return
		}
		_, err = fmt.Fprintf(w, "builds for %s\n", token.Node.Host)
		if err != nil {
			log.Printf("failed to write the response: %v", err)
		}
	})
}

// An authorization server that takes workload authorization grants, on the
// tailnet: Issuer is tsiam's node, which Tailscale's HTTP client reaches.
func ExampleVerifier_workloadAuthorizationGrant() {
	var tailnet *http.Client // tsnet.Server's HTTPClient
	verifier := &verify.Verifier{
		Issuer:   "https://tsiam.example.ts.net",
		Audience: "https://auth.example.com", // this server's own issuer URL
		Profile:  verify.ProfileWAG,
		HTTP:     tailnet,
	}
	http.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		grant, err := verifier.Verify(r.Context(), r.PostFormValue("assertion"))
		switch {
		case errors.Is(err, verify.ErrInvalid):
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		case err != nil:
			log.Print(err)
			http.Error(w, `{"error":"temporarily_unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		log.Printf("agent %s, called %q, asks for %q", grant.Subject, grant.Nickname, grant.Scope)
	})
}
