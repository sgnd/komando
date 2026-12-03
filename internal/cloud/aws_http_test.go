package cloud

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/sgnd/komando/internal/transport"
)

// komando's AWS client keeps the SDK's own redirect rule (only 307 and
// 308, no session token to another host) and adds komando's: no redirect
// from https to plain http.
func TestAWSHTTPClientRedirects(t *testing.T) {
	var plainHit atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainHit.Store(true) }))
	t.Cleanup(plain.Close)
	var tokenElsewhere atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tokenElsewhere.Store(r.Header.Get("X-Amz-Security-Token"))
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/302":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/other":
			http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
		case "/down":
			http.Redirect(w, r, plain.URL+"/x", http.StatusTemporaryRedirect)
		}
	}))
	t.Cleanup(srv.Close)
	tr, _ := transport.HTTPTransport(srv.Client().Transport)
	c := awsHTTPClient(tr)
	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-Amz-Security-Token", "made-up-session-token")
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return resp, err
	}
	if resp, err := get("/302"); err != nil || resp.StatusCode != http.StatusFound {
		t.Errorf("a 302 was followed: %v %v", resp, err)
	}
	if _, err := get("/other"); err != nil {
		t.Fatalf("a 307 to another https host: %v", err)
	}
	if v, _ := tokenElsewhere.Load().(string); v != "" {
		t.Error("the session token went on to another host")
	}
	var d *transport.DowngradeError
	if _, err := get("/down"); !errors.As(err, &d) || plainHit.Load() {
		t.Errorf("a 307 to plain http was followed: %v", err)
	}
}

// Without AWS keys the SDK asks the instance metadata service last. Where
// that address takes the connection and never answers, one request of
// komando's metadata client gives up after the SDK's 500 ms, as the SDK's
// own client does; komando's other AWS clients have no such limit.
func TestAWSMetadataClientFailsFast(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // never answered
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	t.Setenv("HTTP_PROXY", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/latest/meta-data/", nil)
	t0 := time.Now()
	resp, err := imdsHTTPClient().Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("an answer from a server that never answers")
	}
	if took := time.Since(t0); took > 1500*time.Millisecond {
		t.Errorf("the metadata request took %v to fail", took)
	}
}

// The AWS SDK does not try a refused redirect again: the answer would be
// the same, so the request is sent once.
func TestAWSDoesNotRetryARefusedRedirect(t *testing.T) {
	err := &smithyhttp.RequestSendError{Err: &url.Error{Op: "Get", URL: "https://sts.example.com/", Err: &transport.DowngradeError{Target: "http://sts.example.com"}}}
	if got := retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err); got != aws.FalseTernary {
		t.Errorf("the SDK would retry a refused redirect: %v", got)
	}
}

// The container credentials get komando's client (the redirect rule, the
// refusing transport), not one the SDK builds for them.
func TestAWSContainerCredentialsUseKomandosClient(t *testing.T) {
	var lo config.LoadOptions
	if err := withContainerClient()(&lo); err != nil || lo.EndpointCredentialOptions == nil {
		t.Fatalf("no container credential options: %v", err)
	}
	var o endpointcreds.Options
	lo.EndpointCredentialOptions(&o)
	hc, ok := o.HTTPClient.(*http.Client)
	if !ok || hc.CheckRedirect == nil {
		t.Fatalf("the container credentials client is %T", o.HTTPClient)
	}
	if _, ok := transport.HTTPTransport(hc.Transport); !ok || hc.Transport == nil {
		t.Errorf("its transport is %T", hc.Transport)
	}
	if _, isPlain := hc.Transport.(*http.Transport); isPlain {
		t.Error("its transport does not refuse a redirect to plain http")
	}
}
