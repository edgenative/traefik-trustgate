// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

// Test-only module: runs the plugin as Traefik does, interpreted by Yaegi (the
// version Traefik v3.8 pins) with only the standard library symbols. Code can
// pass go test and still fail under Yaegi, so CI runs this. Dependencies are
// vendored, so it builds offline. Never shipped in the plugin.
package yaegitest

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

func yaegiGate(t *testing.T) http.Handler {
	t.Helper()
	gopath := t.TempDir()
	dir := filepath.Join(gopath, "src", "github.com", "edgenative")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs("..")
	if err := os.Symlink(root, filepath.Join(dir, "traefik-trustgate")); err != nil {
		t.Fatal(err)
	}
	i := interp.New(interp.Options{GoPath: gopath})
	if err := i.Use(stdlib.Symbols); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Eval(`import ("context"; "net/http"; tg "github.com/edgenative/traefik-trustgate")`); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Eval(`func mk(next http.Handler) (http.Handler, error) {
		c := tg.CreateConfig()
		c.TrustedCIDRs = []string{"192.0.2.0/24", "2001:db8::/32"}
		c.RequireClientCert = true
		c.RefuseTokensFromUntrusted = true
		return tg.New(context.Background(), next, c, "yaegi")
	}`); err != nil {
		t.Fatal(err)
	}
	v, err := i.Eval("mk")
	if err != nil {
		t.Fatal(err)
	}
	h, err := v.Interface().(func(http.Handler) (http.Handler, error))(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUnderYaegi(t *testing.T) {
	h := yaegiGate(t)
	cases := []struct {
		name, remote, auth string
		peer, verified     bool
		want               int
	}{
		{"trusted, no cert", "192.0.2.10:1", "", false, false, 200},
		{"trusted v6, token", "[2001:db8::5]:1", "token abc", false, false, 200},
		{"untrusted, no cert", "203.0.113.9:1", "", false, false, 403},
		{"untrusted, verified cert", "203.0.113.9:1", "", true, true, 200},
		{"untrusted, verified cert, Basic", "203.0.113.9:1", "Basic eDp5", true, true, 200},
		{"untrusted, presented but unverified cert", "203.0.113.9:1", "", true, false, 403},
		{"untrusted, verified cert, token", "203.0.113.9:1", "token abc", true, true, 403},
		{"untrusted, verified cert, Bearer", "203.0.113.9:1", "Bearer x", true, true, 403},
		{"plain HTTP from untrusted", "203.0.113.9:1", "", false, false, 403},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.remote
		req.Header.Set("X-Forwarded-For", "192.0.2.1") // must be ignored
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		if c.name != "plain HTTP from untrusted" {
			req.TLS = &tls.ConnectionState{}
		} else {
			req.TLS = nil
		}
		if c.peer {
			req.TLS.PeerCertificates = []*x509.Certificate{{}}
		}
		if c.verified {
			req.TLS.VerifiedChains = [][]*x509.Certificate{{{}}}
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != c.want {
			t.Errorf("%s: got %d want %d", c.name, rw.Code, c.want)
		}
	}
}
