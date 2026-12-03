package registry

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/transport"
)

// storageOverHTTP is an https registry whose blobs go on to storage over plain
// http, as registry:2 with an http MinIO and redirects on does.
func storageOverHTTP(t *testing.T) (*fakeRegistry, *Client) {
	t.Helper()
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the plain storage got a request")
	}))
	t.Cleanup(storage.Close)
	f := &fakeRegistry{manifests: map[string][]byte{}, ctypes: map[string]string{}, blobs: map[string][]byte{},
		repoBlobs: map[string]bool{}, uploads: map[string]string{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/blobs/sha256:") {
			http.Redirect(w, r, storage.URL+"/bucket/blob?X-Amz-Signature=made-up", http.StatusTemporaryRedirect)
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	u, _ := url.Parse(srv.URL)
	return f, New(context.Background(), u.Host, TLS{RootCAs: pool}, "", "", nil)
}

// image inspect still shows what the manifest says, and says why the
// build date, labels and platforms are missing.
func TestInspectWarnsOfStorageOverHTTP(t *testing.T) {
	f, c := storageOverHTTP(t)
	cfg := f.addBlob("app", []byte(`{"created":"2026-12-01T00:00:00Z","os":"linux","architecture":"amd64"}`))
	layer := f.addBlob("app", []byte("layer"))
	f.addManifest("app", "1.0", "application/vnd.oci.image.manifest.v1+json",
		manifestDoc{MediaType: "application/vnd.oci.image.manifest.v1+json", Config: &cfg, Layers: []descriptor{layer}})
	m, err := c.Inspect(context.Background(), "app", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	if m.Created != "" || len(m.Warnings) != 1 || m.Warnings[0] != StorageHTTPWarning {
		t.Errorf("created %q, warnings %q", m.Created, m.Warnings)
	}
}

// copy stops at the first blob with the refusal, which the CLI turns into
// REGISTRY_STORAGE_DENIED.
func TestCopyStopsAtStorageOverHTTP(t *testing.T) {
	f, src := storageOverHTTP(t)
	dst, dstSrv := newFake()
	defer dstSrv.Close()
	cfg := f.addBlob("app", []byte(`{"architecture":"amd64"}`))
	f.addManifest("app", "1.0", "application/vnd.oci.image.manifest.v1+json",
		manifestDoc{MediaType: "application/vnd.oci.image.manifest.v1+json", Config: &cfg})
	_, err := Copy(context.Background(), src, "app", "1.0", client(t, dstSrv), "app", "1.0")
	var storage *StorageHTTPError
	if !errors.As(err, &storage) || !strings.HasPrefix(storage.Target, "http://127.0.0.1:") {
		t.Fatalf("copy: %v, want the refused redirect to storage", err)
	}
	if len(dst.blobs) != 0 {
		t.Error("a blob reached the destination")
	}
}

// Only a blob GET to a readable plain-http target is the storage case: a
// refusal with no target (an unreadable Location) is not.
func TestStorageHTTPOnlyWithATarget(t *testing.T) {
	var storage *StorageHTTPError
	if errors.As(storageHTTP(&transport.DowngradeError{}), &storage) {
		t.Error("an unreadable Location became the storage case")
	}
	if !errors.As(storageHTTP(&transport.DowngradeError{Target: "http://minio:9000"}), &storage) || storage.Target != "http://minio:9000" {
		t.Error("a blob redirect to http storage is not the storage case")
	}
}
