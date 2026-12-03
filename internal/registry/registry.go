// Package registry talks to container registries (Docker Hub, GHCR,
// GitLab, Harbor, ECR, ACR, Artifact Registry, registry:2) over the OCI
// Distribution API, with basic or bearer-token auth.
package registry

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sgnd/komando/internal/postquantum"
	"github.com/sgnd/komando/internal/transport"
)

// Accept lists the manifest types komando reads.
const Accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

// Client calls one registry.
type Client struct {
	Base       *url.URL
	User       string
	Password   string
	http       *http.Client
	skipVerify bool // the certificate is not checked (?tls=skip-verify)
	mu         sync.Mutex
	tokens     map[string]string // scope -> bearer token
}

// TLS says how a client talks to its registry. The zero value is HTTPS
// with the certificate checked against the system's CAs.
type TLS struct {
	Plain      bool           // plain HTTP (a local registry:2)
	SkipVerify bool           // HTTPS without checking the certificate
	RootCAs    *x509.CertPool // the CAs to trust in place of the system's (nil = system)
}

// CAPool is the system's CAs plus the PEM certificates in pem, for a
// registry with a certificate from a private CA (mkcert, an internal CA).
func CAPool(pem []byte) (*x509.CertPool, error) {
	pool := transport.Roots()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no PEM certificate found (it starts with -----BEGIN CERTIFICATE-----)")
	}
	return pool, nil
}

// New makes a client. host is host[:port]. dial may be nil; it gets the
// host name, not an address, so a --via server resolves the name itself
// (its /etc/hosts applies), while the certificate check and the Host
// header keep using the name. ctx carries `komando test`'s report of each
// TLS handshake (postquantum.Watch), if any; the client does not keep it.
func New(ctx context.Context, host string, t TLS, user, password string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Client {
	scheme := "https"
	if t.Plain {
		scheme = "http"
	}
	if host == "docker.io" || host == "index.docker.io" {
		host = "registry-1.docker.io"
	}
	tr := &http.Transport{TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true,
		TLSClientConfig: postquantum.Watch(ctx, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: t.RootCAs, InsecureSkipVerify: t.SkipVerify})}
	if dial != nil {
		tr.DialContext = dial // the --via path is the way out
	} else {
		// without a limit, an address that never answers waits for the
		// system's own (75 s and more)
		tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		tr.Proxy = transport.Proxy() // HTTPS_PROXY and NO_PROXY, as docker reads them
	}
	return &Client{Base: &url.URL{Scheme: scheme, Host: host}, User: user, Password: password, skipVerify: t.SkipVerify,
		http: transport.Client(tr, 2*time.Minute), tokens: map[string]string{}}
}

// CheckedTLS says whether the client talks HTTPS and checks the registry's
// certificate. A cloud login sends a token that is good for far more than
// the registry, so it goes only to a registry whose certificate is checked.
func (c *Client) CheckedTLS() bool {
	return c.Base.Scheme == "https" && !c.skipVerify
}

// Error is an error answer from the registry.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter string // the Retry-After header of a 429 or 503, as sent
	Manifest   bool   // the request was for a manifest or blob: a 404 means the tag is missing
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s (%d)", e.Code, e.Status)
	}
	return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message)
}

// Do sends a request with auth, retrying once with a token if the registry
// asks for one.
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, accept string) (*http.Response, error) {
	u := *c.Base
	u.Path, u.RawQuery = path, q.Encode()
	return c.Send(ctx, method, &u, accept, "", nil, 0)
}

// Send is Do for any URL on the registry (upload locations are absolute)
// and with an optional body. A body cannot be sent twice, so callers get
// the token first with a body-less request in the same scope.
func (c *Client) Send(ctx context.Context, method string, u *url.URL, accept, contentType string, body io.Reader, size int64) (*http.Response, error) {
	scope := scopeFor(u.Path, method)
	// credentials go only to this registry, over its own scheme (never
	// downgraded to http), whatever an upload Location says
	sameHost := u.Scheme == c.Base.Scheme && hostPort(u) == hostPort(c.Base)
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.ContentLength = size
		}
		req.Header.Set("User-Agent", "komando")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		c.mu.Lock()
		tok := c.tokens[scope]
		c.mu.Unlock()
		switch {
		case !sameHost:
		case tok != "":
			req.Header.Set("Authorization", "Bearer "+tok)
		case c.User != "":
			req.SetBasicAuth(c.User, c.Password)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 401 && attempt == 0 && body == nil {
			challenge := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
				return nil, &Error{Status: 401, Code: "UNAUTHORIZED", Message: "wrong user name or password"}
			}
			t, err := c.token(ctx, challenge, scope)
			if err != nil {
				return nil, err
			}
			c.mu.Lock()
			c.tokens[scope] = t
			c.mu.Unlock()
			continue
		}
		if resp.StatusCode >= 300 {
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			var e struct {
				Errors []struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"errors"`
			}
			re := &Error{Status: resp.StatusCode, Code: http.StatusText(resp.StatusCode), RetryAfter: resp.Header.Get("Retry-After"),
				Manifest: strings.Contains(req.URL.Path, "/manifests/") || strings.Contains(req.URL.Path, "/blobs/")}
			if json.Unmarshal(b, &e) == nil && len(e.Errors) > 0 {
				re.Code, re.Message = e.Errors[0].Code, e.Errors[0].Message
			}
			return nil, re
		}
		return resp, nil
	}
	return nil, &Error{Status: 401, Code: "UNAUTHORIZED", Message: "the registry refused the token"}
}

// hostPort is u's host with the scheme's default port made explicit, so
// "ghcr.io" and "ghcr.io:443" are the same place.
func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return strings.ToLower(u.Host)
	}
	port := "443"
	if u.Scheme == "http" {
		port = "80"
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

// scopeFor is the token scope a path needs: repository:NAME:pull (push for
// uploads, delete for deletes), or registry:catalog:*.
func scopeFor(path, method string) string {
	if path == "/v2/_catalog" {
		return "registry:catalog:*"
	}
	rest := strings.TrimPrefix(path, "/v2/")
	for _, sep := range []string{"/manifests/", "/tags/list", "/blobs/"} {
		if i := strings.Index(rest, sep); i > 0 {
			action := "pull"
			switch method {
			case "DELETE":
				action = "delete"
			case "POST", "PUT", "PATCH":
				action = "pull,push"
			}
			return "repository:" + rest[:i] + ":" + action
		}
	}
	return ""
}

// token gets a bearer token from the realm in a WWW-Authenticate challenge.
func (c *Client) token(ctx context.Context, challenge, scope string) (string, error) {
	params := map[string]string{}
	for _, part := range splitParams(challenge[len("bearer "):]) {
		k, v, _ := strings.Cut(part, "=")
		params[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("komando cannot read the registry's login challenge %q", challenge)
	}
	if realm.Scheme != "https" && c.Base.Scheme == "https" {
		// the password would travel in clear to the token service
		return "", &Error{Status: 401, Code: "UNAUTHORIZED", Message: "the registry's token service is not https: " + realm.String()}
	}
	q := realm.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", realm.String(), nil)
	if err != nil {
		return "", err
	}
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return "", &Error{Status: resp.StatusCode, Code: "TOOMANYREQUESTS", Message: "the token service says too many requests",
			RetryAfter: resp.Header.Get("Retry-After")}
	}
	if resp.StatusCode != 200 {
		return "", &Error{Status: resp.StatusCode, Code: "UNAUTHORIZED", Message: "the token service refused the login"}
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	// a token is a few kilobytes; the token service decides how much it
	// sends, so komando reads at most 1 MiB of it
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return "", fmt.Errorf("komando cannot read the token service's reply: %w", err)
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	return t.Token, nil
}

// splitParams splits a,b="x,y",c on commas outside quotes.
func splitParams(s string) []string {
	var parts []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case r == ',' && !quoted:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(parts, cur.String())
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, accept string, v any) (http.Header, error) {
	resp, err := c.Do(ctx, "GET", path, q, accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return resp.Header, json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(v)
}

// Ping checks that the registry answers and accepts the login (GET /v2/).
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.Do(ctx, "GET", "/v2/", nil, "")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Catalog lists repositories (registries like Docker Hub do not allow it).
func (c *Client) Catalog(ctx context.Context, limit int) ([]string, error) {
	return c.pages(ctx, "/v2/_catalog", "repositories", limit)
}

// Tags lists a repository's tags.
func (c *Client) Tags(ctx context.Context, repo string, limit int) ([]string, error) {
	return c.pages(ctx, "/v2/"+repo+"/tags/list", "tags", limit)
}

// pages reads a paged list, following the Link header, up to limit items.
func (c *Client) pages(ctx context.Context, path, field string, limit int) ([]string, error) {
	var all []string
	q := url.Values{"n": {fmt.Sprint(min(limit, 1000))}}
	for len(all) < limit {
		var r map[string]json.RawMessage
		h, err := c.getJSON(ctx, path, q, "", &r)
		if err != nil {
			return nil, err
		}
		var items []string
		if raw, ok := r[field]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, err
			}
		}
		all = append(all, items...)
		next := nextLink(h.Get("Link"))
		if next == nil || len(items) == 0 {
			break
		}
		path, q = next.Path, next.Query()
	}
	sort.Strings(all) // the API promises lexical order; not every registry keeps it
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func nextLink(h string) *url.URL {
	if h == "" || !strings.Contains(h, `rel="next"`) {
		return nil
	}
	start, end := strings.Index(h, "<"), strings.Index(h, ">")
	if start < 0 || end < start {
		return nil
	}
	u, err := url.Parse(h[start+1 : end])
	if err != nil {
		return nil
	}
	return u
}

// Manifest is what `registry inspect` shows.
type Manifest struct {
	Repo      string            `json:"repo"`
	Ref       string            `json:"ref"`
	Digest    string            `json:"digest"`
	MediaType string            `json:"media_type"`
	Size      int64             `json:"size,omitempty"` // layers, compressed
	Layers    int               `json:"layers,omitempty"`
	Platforms []string          `json:"platforms,omitempty"`
	Created   string            `json:"created,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	// Warnings: what is missing and why (the image config that storage
	// would serve over plain http)
	Warnings []string `json:"warnings,omitempty"`
}

// StorageHTTPWarning is the warning of an image whose config blob the
// registry sends on to storage over plain http.
const StorageHTTPWarning = "build date, labels and platforms are missing: the registry sends the image's config on to storage over plain http, which komando does not follow from https; serve that storage over https, or let the registry serve its layers itself (registry:2: storage.redirect.disable: true; Harbor: storage_service.redirect.disable)"

// StorageHTTPError is a blob GET that the registry sent on to storage over
// plain http (Target, scheme and host), which komando refused. Only a blob
// GET with a target that could be read is one: a refused redirect of a
// token service, of /v2/ or with an unreadable Location stays the
// transport's own error.
type StorageHTTPError struct {
	Target string
	Err    error
}

func (e *StorageHTTPError) Error() string { return e.Err.Error() }
func (e *StorageHTTPError) Unwrap() error { return e.Err }

// storageHTTP is err as a StorageHTTPError when it refused a blob's
// redirect to a readable plain-http target, and err otherwise.
func storageHTTP(err error) error {
	var down *transport.DowngradeError
	if errors.As(err, &down) && down.Target != "" {
		return &StorageHTTPError{Target: down.Target, Err: err}
	}
	return err
}

// Inspect reads a manifest (or index) and, for one image, its config.
func (c *Client) Inspect(ctx context.Context, repo, ref string) (*Manifest, error) {
	var m struct {
		MediaType string `json:"mediaType"`
		Config    struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Size int64 `json:"size"`
		} `json:"layers"`
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	h, err := c.getJSON(ctx, "/v2/"+repo+"/manifests/"+ref, nil, Accept, &m)
	if err != nil {
		return nil, err
	}
	res := &Manifest{Repo: repo, Ref: ref, Digest: h.Get("Docker-Content-Digest"), MediaType: cmp.Or(m.MediaType, h.Get("Content-Type"))}
	first := ""
	for _, p := range m.Manifests {
		if p.Platform.OS == "unknown" {
			continue // attestations
		}
		if first == "" {
			first = p.Digest
		}
		s := p.Platform.OS + "/" + p.Platform.Architecture
		if p.Platform.Variant != "" {
			s += "/" + p.Platform.Variant
		}
		res.Platforms = append(res.Platforms, s)
	}
	for _, l := range m.Layers {
		res.Size += l.Size
	}
	res.Layers = len(m.Layers)
	if m.Config.Digest != "" {
		var cfg struct {
			Created string `json:"created"`
			OS      string `json:"os"`
			Arch    string `json:"architecture"`
			Config  struct {
				Labels map[string]string `json:"Labels"`
			} `json:"config"`
		}
		_, err := c.getJSON(ctx, "/v2/"+repo+"/blobs/"+m.Config.Digest, nil, "", &cfg)
		var storage *StorageHTTPError
		switch {
		case err == nil:
			res.Created, res.Labels = cfg.Created, cfg.Config.Labels
			if cfg.OS != "" {
				res.Platforms = []string{cfg.OS + "/" + cfg.Arch}
			}
		case errors.As(storageHTTP(err), &storage):
			res.Warnings = append(res.Warnings, StorageHTTPWarning)
		}
	}
	if res.Created == "" && first != "" && first != ref {
		// an index: the build date and labels of its first image
		if one, err := c.Inspect(ctx, repo, first); err == nil {
			res.Created, res.Labels = one.Created, one.Labels
		}
	}
	return res, nil
}

// Delete removes a manifest by digest. Every tag pointing at it goes too.
func (c *Client) Delete(ctx context.Context, repo, digest string) error {
	resp, err := c.Do(ctx, "DELETE", "/v2/"+repo+"/manifests/"+digest, nil, "")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
