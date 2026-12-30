// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

package traefik_trustgate

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

func gate(t *testing.T, cfg *Config) http.Handler {
	t.Helper()
	h, err := New(nil, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}), cfg, "t")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type req struct {
	remote   string
	auth     string
	verified bool // a client cert that verified
	peerOnly bool // a cert was presented but did not verify
}

func code(h http.Handler, r req) int {
	hr := httptest.NewRequest(http.MethodGet, "/", nil)
	hr.RemoteAddr = r.remote
	hr.Header.Set("X-Forwarded-For", "192.0.2.1") // must be ignored
	if r.auth != "" {
		hr.Header.Set("Authorization", r.auth)
	}
	hr.TLS = &tls.ConnectionState{}
	if r.verified || r.peerOnly {
		hr.TLS.PeerCertificates = []*x509.Certificate{{}}
	}
	if r.verified {
		hr.TLS.VerifiedChains = [][]*x509.Certificate{{{}}}
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, hr)
	return rw.Code
}

func TestGitPolicy(t *testing.T) {
	// git.example.com: trusted networks pass, everyone else needs a cert, and API
	// tokens are refused from outside the trusted networks.
	h := gate(t, &Config{TrustedCIDRs: []string{"192.0.2.0/24", "2001:db8::/32"},
		RequireClientCert: true, RefuseTokensFromUntrusted: true, StatusCode: 403})
	cases := map[string]struct {
		r    req
		want int
	}{
		"trusted, no cert":                 {req{remote: "192.0.2.10:1"}, 200},
		"trusted v6, token":                {req{remote: "[2001:db8::5]:1", auth: "token abc"}, 200},
		"untrusted, verified cert":         {req{remote: "203.0.113.9:1", verified: true}, 200},
		"untrusted, verified cert, Basic":  {req{remote: "203.0.113.9:1", verified: true, auth: "Basic eDp5"}, 200},
		"untrusted, no cert":               {req{remote: "203.0.113.9:1"}, 403},
		"untrusted, unverified cert":       {req{remote: "203.0.113.9:1", peerOnly: true}, 403},
		"untrusted, verified cert, token":  {req{remote: "203.0.113.9:1", verified: true, auth: "token abc"}, 403},
		"untrusted, verified cert, Bearer": {req{remote: "203.0.113.9:1", verified: true, auth: "Bearer x"}, 403},
		"XFF spoof of a trusted address":   {req{remote: "203.0.113.9:1"}, 403},
	}
	for name, c := range cases {
		if got := code(h, c.r); got != c.want {
			t.Errorf("%s: got %d want %d", name, got, c.want)
		}
	}
}

func TestTokensOnly(t *testing.T) {
	h := gate(t, &Config{TrustedCIDRs: []string{"192.0.2.0/24"}, RefuseTokensFromUntrusted: true, StatusCode: 403})
	if got := code(h, req{remote: "203.0.113.9:1"}); got != 200 {
		t.Errorf("no token, no cert: got %d want 200", got)
	}
	if got := code(h, req{remote: "203.0.113.9:1", auth: "token x"}); got != 403 {
		t.Errorf("untrusted token: got %d want 403", got)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for i, c := range []*Config{
		{StatusCode: 403},
		{RequireClientCert: true, StatusCode: 0},
		{RequireClientCert: true, StatusCode: 403, TrustedCIDRs: []string{"nope"}},
	} {
		if _, err := New(nil, http.NotFoundHandler(), c, "t"); err == nil {
			t.Errorf("config %d: want error", i)
		}
	}
}
