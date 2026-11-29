// releasesite stands in for github.com in the e2e lab's install area
// (test/e2e/checks/install.sh). It serves komando releases from a folder
// over HTTPS at the paths install.sh and `komando update` use, and sends
// downloads on to a second host, as GitHub sends them to its CDN. Its
// certificate comes from a CA it makes at start and writes to -ca. The
// newest release is the tag in DIR/latest, read on every request.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	site     = "github.com"
	cdn      = "release-assets.githubusercontent.com"
	releases = "/sgnd/komando/releases"
)

func main() {
	dir := flag.String("dir", "/site", "the releases, one folder per tag, and the file latest")
	caFile := flag.String("ca", "/ca/lab-ca.crt", "where to write the CA certificate")
	addr := flag.String("addr", ":443", "the address to listen on")
	flag.Parse()

	cert, caPEM, err := certificates()
	if err != nil {
		log.Fatal(err)
	}
	// written under another name first: the lab waits for the file, and must
	// never read half of it
	if err := os.WriteFile(*caFile+".new", caPEM, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename(*caFile+".new", *caFile); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           logged(routes(*dir)),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("serving %s for %s and %s on %s", *dir, site, cdn, *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func routes(dir string) http.Handler {
	mux := http.NewServeMux()
	// GitHub answers /releases/latest with a redirect to the newest tag's page
	mux.HandleFunc("GET "+site+releases+"/latest", func(w http.ResponseWriter, r *http.Request) {
		tag, err := latest(dir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "https://"+site+releases+"/tag/"+tag, http.StatusFound)
	})
	mux.HandleFunc("GET "+site+releases+"/latest/download/{file}", func(w http.ResponseWriter, r *http.Request) {
		tag, err := latest(dir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "https://"+site+releases+"/download/"+tag+"/"+r.PathValue("file"), http.StatusFound)
	})
	mux.HandleFunc("GET "+site+releases+"/download/{tag}/{file}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := releaseFile(dir, r.PathValue("tag"), r.PathValue("file")); err != nil {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "https://"+cdn+"/"+r.PathValue("tag")+"/"+r.PathValue("file"), http.StatusFound)
	})
	mux.HandleFunc("GET "+cdn+"/{tag}/{file}", func(w http.ResponseWriter, r *http.Request) {
		f, err := releaseFile(dir, r.PathValue("tag"), r.PathValue("file"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, f)
	})
	return mux
}

// releaseFile is the path of a release's file, when it is one: a plain
// name in the tag's folder.
func releaseFile(dir, tag, file string) (string, error) {
	for _, n := range []string{tag, file} {
		if n == "" || strings.HasPrefix(n, ".") || strings.ContainsAny(n, `/\`) {
			return "", errors.New("not a release file")
		}
	}
	f := filepath.Join(dir, tag, file)
	if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("no such release file")
	}
	return f, nil
}

func latest(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "latest"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func logged(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s https://%s%s", r.Method, r.Host, r.URL.Path)
		h.ServeHTTP(w, r)
	})
}

// certificates makes a CA and, signed by it, the server's certificate for
// both host names. Only the CA certificate leaves the process.
func certificates() (tls.Certificate, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "komando e2e release site CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: site},
		DNSNames:     []string{site, cdn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), nil
}
