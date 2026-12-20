---
description: Harden OAuth 2.0 flows with PKCE S256 enforcement, Pushed Authorization Requests (PAR), JARM, mTLS Certificate-Bound Tokens, and DPoP.
icon: lock
---

# Enable FAPI & Advanced Security (PKCE, PAR, JARM, mTLS, DPoP)

This guide shows how to configure Authly's **Financial-grade API (FAPI)** and **OAuth 2.0 Security Best Current Practice** features.

---

## 1. Enforce PKCE with `S256`

Require Proof Key for Code Exchange (RFC 7636) on all `authorization_code` grants and reject the `plain` challenge method:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.enforce_pkce = true
  config.enforce_pkce_s256 = true
end
```

---

## 2. Require Pushed Authorization Requests (PAR / RFC 9126)

Move authorization request parameters from front-channel browser URLs to an authenticated back-channel `POST /oauth/par` call:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.par_ttl = 90.seconds
  config.require_par = true
end
```

{% tabs %}
{% tab title="Step 1: Back-Channel Push (POST /oauth/par)" %}
```http
POST /oauth/par HTTP/1.1
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/x-www-form-urlencoded

response_type=code&redirect_uri=https://app.example.com/cb&scope=openid+read&state=xyz&code_challenge=CHALLENGE&code_challenge_method=S256
```

Response (`201 Created`):

```json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:4a8b9c...",
  "expires_in": 90
}
```
{% endtab %}

{% tab title="Step 2: Front-Channel Redirect (GET /oauth/authorize)" %}
```http
GET /oauth/authorize?client_id=CLIENT_ID&request_uri=urn:ietf:params:oauth:request_uri:4a8b9c...
```
{% endtab %}
{% endtabs %}

---

## 3. Enable JWT Secured Authorization Response Mode (JARM / RFC 9101)

Sign and optionally encrypt authorization responses (`query.jwt`, `fragment.jwt`, `form_post.jwt`, `jwt`) so authorization codes and states cannot be tampered with or leaked in redirect parameters:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.jarm_signing_key = File.read("jarm_private.pem")
  config.jarm_signing_alg = JWT::Algorithm::RS256

  # Optional JWE encryption
  config.jarm_encryption_key = File.read("client_encryption_public.pem")
  config.jarm_encryption_alg = "RSA-OAEP-256"
  config.jarm_encryption_enc = "A256GCM"

  config.default_jarm_response_mode = "query.jwt"
  config.jarm_lifetime = 10.minutes
end
```

---

## 4. Bind Access Tokens to Client TLS Certificates (mTLS / RFC 8705)

Bind access tokens to the SHA-256 thumbprint (`cnf.x5t#S256`) of the client's mutual TLS certificate:

{% tabs %}
{% tab title="Authly Configuration" %}
```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.require_certificate_bound_tokens = true
  config.trusted_ca_certificates = [
    File.read("/etc/ssl/certs/client-ca.pem"),
  ]
end
```
{% endtab %}

{% tab title="Nginx Reverse Proxy" %}
```nginx title="/etc/nginx/conf.d/authly.conf"
server {
    listen 443 ssl;
    ssl_client_certificate /etc/ssl/certs/client-ca.pem;
    ssl_verify_client on;

    location / {
        proxy_pass http://authly_upstream;
        proxy_set_header X-Client-Certificate $ssl_client_raw_cert;
    }
}
```
{% endtab %}
{% endtabs %}

---

## 5. Bind Tokens to a Client Key (DPoP / RFC 9449)

DPoP binds a token to a key the client holds, without TLS client certificates: a stolen token is useless without
the private key. It suits clients that cannot keep a secret or a certificate, such as agents, CLIs and browser apps.

The client makes a key pair (ES256 or EdDSA by default) and, with every request, sends a short JWT signed by it in the
`DPoP` header: `typ` `dpop+jwt`, the public key as `jwk`, and the claims `jti` (unique), `htm` (the method), `htu`
(the URL, without query) and `iat`. To a resource server it adds `ath`, the base64url SHA-256 of the access token.

At the token endpoint nothing needs configuring: a request with a proof gets `"token_type": "DPoP"`, an access token
with `cnf.jkt` (the key's thumbprint) and a refresh token that only a proof by the same key redeems. To refuse
bearer tokens altogether:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.base_url = "https://auth.example.com" # proofs name https://auth.example.com/oauth/token
  config.require_dpop = true                    # a token request without a proof is invalid_dpop_proof
  config.dpop_proof_ttl = 2.minutes
end
```

Each proof is accepted once (`dpop_replay_limiter`). With several nodes, give it a shared `AttemptLimiter`.

On the resource server, give `Handler::Bearer` the server's public address. It then accepts
`Authorization: DPoP <token>` with a proof for that address and the request's path, and it refuses a key-bound token
sent as a plain bearer token:

```crystal title="src/api.cr"
verifier = Authly::StrategyTokenVerifier.new(audience: "https://api.example.com")
bearer = Authly::Handler::Bearer.new(verifier, realm: "api", dpop_url: "https://api.example.com")
```

A server with its own token check calls `Authly::DPoP.verify_resource_request` after verifying the token:

```crystal title="src/api/dpop_check.cr"
def dpop_proof_ok?(request : HTTP::Request, token : String, claims : Hash(String, JSON::Any)) : Bool
  return true unless Authly::DPoP.bound_key(claims) # a bearer token: no proof needed
  url = Authly::DPoP.request_url(request, "https://api.example.com")
  Authly::DPoP.verify_resource_request(request, token, claims, url)
  true
rescue Authly::DPoP::InvalidProof
  false # answer 401 with WWW-Authenticate: DPoP error="invalid_dpop_proof"
end
```

Server-provided nonces (`DPoP-Nonce`) and binding an authorization code to a key (`dpop_jkt`) are not supported yet.
