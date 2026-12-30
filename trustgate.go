// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

// Package traefik_trustgate is a Traefik middleware for "trusted networks, or
// prove who you are" edges:
//
//   - requireClientCert: a client inside trustedCIDRs passes; anyone else
//     must have presented a client certificate that verified. Pair it with a
//     TLS option of clientAuthType VerifyClientCertIfGiven, which requests a
//     certificate, verifies it when given, and lets a client without one finish
//     the handshake so this middleware can decide by source address.
//   - refuseTokensFromUntrusted: an Authorization header of type token or
//     bearer from outside trustedCIDRs is refused before it reaches the app.
//     Browser sessions (cookies) and git over HTTPS (Basic) are unaffected.
//
// This is nginx's `ssl_verify_client optional` with
// `if ("${trusted}${ssl_client_verify}" !~ "^(1|0SUCCESS$)") { return 403; }`,
// and the matching token map, as one middleware.
package traefik_trustgate

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Config is the middleware configuration.
type Config struct {
	TrustedCIDRs              []string `json:"trustedCIDRs,omitempty"`
	RequireClientCert         bool     `json:"requireClientCert,omitempty"`
	RefuseTokensFromUntrusted bool     `json:"refuseTokensFromUntrusted,omitempty"`
	StatusCode                int      `json:"statusCode,omitempty"`
}

// CreateConfig returns the defaults.
func CreateConfig() *Config {
	return &Config{StatusCode: http.StatusForbidden}
}

type trustgate struct {
	next         http.Handler
	trusted      []*net.IPNet
	requireCert  bool
	refuseTokens bool
	status       int
}

// New builds the middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if !config.RequireClientCert && !config.RefuseTokensFromUntrusted {
		return nil, fmt.Errorf("trustgate %s: enable requireClientCert and/or refuseTokensFromUntrusted", name)
	}
	if config.StatusCode < 100 || config.StatusCode > 599 {
		return nil, fmt.Errorf("trustgate %s: statusCode %d is not an HTTP status", name, config.StatusCode)
	}
	t := &trustgate{next: next, requireCert: config.RequireClientCert,
		refuseTokens: config.RefuseTokensFromUntrusted, status: config.StatusCode}
	for _, c := range config.TrustedCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("trustgate %s: trustedCIDRs: %w", name, err)
		}
		t.trusted = append(t.trusted, n)
	}
	return t, nil
}

func (t *trustgate) isTrusted(req *http.Request) bool {
	// The TCP peer (or PROXY-protocol source), never X-Forwarded-For.
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range t.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func hasToken(req *http.Request) bool {
	a := strings.ToLower(req.Header.Get("Authorization"))
	return strings.HasPrefix(a, "token ") || strings.HasPrefix(a, "bearer ")
}

func (t *trustgate) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	trusted := t.isTrusted(req)
	refuse := false
	if t.refuseTokens && !trusted && hasToken(req) {
		refuse = true
	}
	// VerifiedChains is only set when the certificate verified against the
	// TLS option's CAs; PeerCertificates alone would trust any presented cert.
	if t.requireCert && !trusted && (req.TLS == nil || len(req.TLS.VerifiedChains) == 0) {
		refuse = true
	}
	if refuse {
		rw.WriteHeader(t.status)
		return
	}
	t.next.ServeHTTP(rw, req)
}
