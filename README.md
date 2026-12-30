# traefik-trustgate

A Traefik middleware for edges where you either come from a trusted network or prove who you are.

- **`requireClientCert`:** a client inside `trustedCIDRs` passes. Anyone else must present a
  TLS client certificate that verified.
- **`refuseTokensFromUntrusted`:** an `Authorization: token …` or `Bearer …` header from outside
  `trustedCIDRs` is refused before it reaches the app. Browser sessions (cookies) and git over
  HTTPS (Basic) are unaffected. Stolen CI tokens can then only be used from your own networks.

The client address is the TCP peer (or the PROXY-protocol source), never `X-Forwarded-For`.

It replaces this nginx pattern, which Traefik cannot express natively. TLS options are chosen
by SNI, not by source address, and no router rule tests for a client certificate:

```nginx
ssl_verify_client optional;
set $src_cert "${trusted_src}${ssl_client_verify}";
if ($src_cert !~ "^(1|0SUCCESS$)") { return 403; }
```

## Configuration

Pair it with a TLS option that **asks for** a certificate, **verifies** one when given, and lets
a client without one finish the handshake:

```yaml
tls:
  options:
    clientcert-optional:
      clientAuth:
        caFiles: [/etc/traefik/client-ca.crt]
        clientAuthType: VerifyClientCertIfGiven
http:
  routers:
    git:
      rule: Host(`git.example.com`)
      tls: {options: clientcert-optional}
      middlewares: [git-gate]
      service: git
  middlewares:
    git-gate:
      plugin:
        trustgate:
          trustedCIDRs: ["192.0.2.0/24", "2001:db8::/32"]
          requireClientCert: true
          refuseTokensFromUntrusted: true
          statusCode: 403   # default
```

A certificate from another CA fails the TLS handshake. The middleware only counts a certificate
that verified (`VerifiedChains`), never one that was merely presented.

## Trusted networks skip forward-auth: no plugin needed

nginx's `satisfy any` (allowlisted clients skip Authentik, everyone else logs in) is two
routers in Traefik:

```yaml
rancher-api-trusted:
  rule: Host(`rancher.example.com`) && PathPrefix(`/api/`) && ClientIP(`192.0.2.0/24`)
  priority: 300
  service: rancher
rancher:
  rule: Host(`rancher.example.com`)
  middlewares: [authentik]
  service: rancher
```

## Tested

- **Unit tests:** `go test ./...`.
- **Under Yaegi:** `cd yaegitest && go test ./...` replays the policy matrix through the plugin
  as Traefik runs it (Yaegi v0.16.3, standard library only). Its dependencies are vendored, so CI
  (`.github/workflows/ci.yml`) downloads nothing at job time.
- **Under Traefik v3.8.2,** over real TLS with PROXY-protocol source addresses:
  - trusted, no cert → 200; untrusted, no cert → 403;
  - untrusted with a good cert → 200, including git Basic auth;
  - untrusted with a good cert and an API token → 403;
  - a cert from another CA → TLS `unknown ca`;
  - the two-router `satisfy any` pattern → trusted `/api/` reaches the backend, everyone else gets forward-auth.

## Licence

Apache-2.0, see `LICENSE`.
