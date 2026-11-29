// Command sso is a stand-in for AWS IAM Identity Center in the end-to-end
// lab: the OIDC device login that `komando login aws` runs and the portal
// logout that `komando logout aws` calls. No AWS account is at hand, and
// moto does not serve the device login. It serves plain HTTP on :8080,
// which the lab publishes on 127.0.0.1 only.
//
// A start URL with "refused" in it is turned down (AccessDeniedException),
// as a person who denies the sign-in in their browser; any other is
// confirmed after one "authorization pending" poll. Logout succeeds only
// with the access token this fake gave.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// The lab's token values: the checks make sure komando never prints them.
const (
	accessToken  = "e2e-sso-access-token-1"
	refreshToken = "e2e-sso-refresh-token-1"
	userCode     = "LABC-0DE1"
)

type server struct {
	mu    sync.Mutex
	polls map[string]int // device code: token polls so far
}

func main() {
	addr := ":8080"
	if a := os.Getenv("SSO_FAKE_ADDR"); a != "" { // a run outside the lab
		addr = a
	}
	s := &server{polls: map[string]int{}}
	srv := &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		StartURL   string `json:"startUrl"`
		DeviceCode string `json:"deviceCode"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in)
	w.Header().Set("Content-Type", "application/json")
	log.Printf("%s %s", r.Method, r.URL.Path)
	switch r.URL.Path {
	case "/client/register":
		fmt.Fprintf(w, `{"clientId":"e2e-client","clientSecret":"e2e-client-secret","clientSecretExpiresAt":%d}`, time.Now().Add(90*24*time.Hour).Unix())
	case "/device_authorization":
		code := "accepted"
		if strings.Contains(in.StartURL, "refused") {
			code = "refused"
		}
		// not https: komando opens only an https page in a browser
		fmt.Fprintf(w, `{"deviceCode":%q,"userCode":%q,"verificationUriComplete":"http://sso.lab.test/device?user_code=%s","interval":1,"expiresIn":60}`,
			code, userCode, userCode)
	case "/token":
		s.mu.Lock()
		s.polls[in.DeviceCode]++
		n := s.polls[in.DeviceCode]
		s.mu.Unlock()
		switch {
		case n == 1:
			fail(w, "AuthorizationPendingException", "authorization_pending")
		case in.DeviceCode == "refused":
			fail(w, "AccessDeniedException", "access_denied")
		default:
			fmt.Fprintf(w, `{"accessToken":%q,"expiresIn":3600,"refreshToken":%q,"tokenType":"Bearer"}`, accessToken, refreshToken)
		}
	case "/logout":
		if r.Header.Get("X-Amz-Sso_bearer_token") != accessToken {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"Session token not found or invalid"}`)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func fail(w http.ResponseWriter, kind, code string) {
	w.Header().Set("X-Amzn-Errortype", kind)
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, `{"error":%q}`, code)
}
