---
description: Protect HTTP::Server and Azu endpoints with Authly::Handler::Bearer, RequireScope, and audience verification.
icon: shield-check
---

# Protect Resource APIs & Mount in Azu

Authly provides two standalone `HTTP::Handler` middlewares for protecting Resource Server routes:
- `Authly::Handler::Bearer` — Validates `Authorization: Bearer <token>` and populates `context.authly_claims`.
- `Authly::Handler::RequireScope` — Enforces required OAuth2 scopes on verified claims.

{% hint style="info" %}
**Using Azu?** You do not need these two handlers. Azu has access rules of its own (`Azu::Auth`), and Authly tells it who the caller is. [Azu::Auth and Authly](https://azutoolkit.org/docs/azu/explanation/auth-and-authly) explains what each one does, and when an app needs Authly.
{% endhint %}

---

## 1. Mount `Bearer` & `RequireScope`

{% tabs %}
{% tab title="Standard HTTP::Server" %}
```crystal title="src/server.cr" lineNumbers="true"
require "http/server"
require "authly"

verifier = Authly::StrategyTokenVerifier.new(audience: "https://api.example.com")

server = HTTP::Server.new([
  Authly::Handler.new,
  Authly::Handler::Bearer.new(
    verifier,
    realm: "api",
    except_exact: ["/health", "/ready"],
    except: ["/oauth", "/.well-known"],
  ),
  Authly::Handler::RequireScope.all("billing:read", "billing:export", prefixes: ["/billing"]),
  Authly::Handler::RequireScope.any("admin", "super_admin", prefixes: ["/admin"]),
  my_app_handler,
] of HTTP::Handler)
```
{% endtab %}

{% tab title="Azu Framework" %}
<!-- skip: needs azu, which is not a dependency of authly -->
```crystal title="src/app.cr" lineNumbers="true"
require "azu"
require "authly"

struct UsersEndpoint
  include Azu::Endpoint(Azu::Request, Azu::Response::Empty)

  get "/users"
  require_scopes "read:users"

  def call : Azu::Response::Empty
    Azu::Response::Empty.new
  end
end

app = Azu::App.default
# Verifies Bearer tokens and mounts Authly's /oauth and /.well-known routes.
app.config.auth.authly audience: "https://api.example.com", provider: true
app.routes { endpoint UsersEndpoint }
app.start
```
{% endtab %}
{% endtabs %}

{% hint style="warning" %}
**Prefer `except` and `except_exact` over `prefixes` on `Bearer`**
When `Bearer` is configured without `prefixes`, it protects **every** route except those in `except` and `except_exact`, ensuring any new top-level route added later is protected by default.
{% endhint %}

---

## 2. Read Verified Claims in Endpoints

Inside your application handler, access the verified claims via `context.authly_claims!`:

```crystal title="src/endpoints/users_endpoint.cr"
claims = context.authly_claims!
claims.subject             # String?       — The `sub` claim (resource owner or client ID)
claims.client_id           # String?       — The `cid` claim (client ID)
claims.scopes              # Array(String) — Granted scopes
claims.scope?("write")     # Bool          — Check if a specific scope is granted
claims["jti"].as_s         # JSON::Any     — Access any additional claim
```

---

## 3. Customize Token Audience & Claims (`IssuanceOptions`)

Use `config.issuance_options` to attach per-client audiences, custom lifetimes, or custom scalar claims at issuance time:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.issuance_options = ->(client_id : String, grant_type : String) {
    Authly::IssuanceOptions.new(
      audience: "https://orders.example.com",
      expires_at: 15.minutes.from_now,
      additional_claims: {"tenant_id" => "acme"} of String => Authly::AdditionalClaim,
      issue_refresh: grant_type != "client_credentials",
    )
  }
end
```

`IssuanceOptions` wins over everything below: when it names an `audience`, the token is for that one.

---

## 4. Let Clients Ask for a Resource (RFC 8707)

When one authorization server issues tokens for several APIs, a client can say which API a token is for with the
`resource` parameter, and the token comes back with that API as its `aud`. An API whose verifier sets an
`audience` (section 1) then refuses tokens meant for the others, so a token that leaks from one API cannot be
replayed at another.

List, per client, the resources it may ask for:

```crystal title="src/config/authly.cr"
Authly.configure do |config|
  config.resources["web"] = ["https://orders.example.com", "https://files.example.com"]
  config.resources["release-bot"] = ["https://orders.example.com"]
end
```

The client sends `resource` (absolute URIs, repeat the parameter for several) to `/oauth/authorize`, to
`/oauth/par`, to `/oauth/token`, or to more than one of them:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=release-bot&client_secret=...
&resource=https%3A%2F%2Forders.example.com
```

- **One resource** becomes `"aud": "https://orders.example.com"`, several become an array. Without `resource` the
  token keeps the default audience (`access_token_audience` or `base_url`).
- **An authorization code or refresh token remembers its resources.** The token request may name fewer, never
  others: `/oauth/token` with a code issued for orders and files may ask for files alone, and the next refresh
  may ask for orders again. A refused resource does not use up the code or the refresh token.
- **Anything else is `invalid_target`:** a resource that is not an absolute URI with a host, one with a fragment,
  one the client is not listed for, and every resource for a client with no entry. The authorization endpoint
  redirects back with `error=invalid_target`; the token endpoint answers `400`.
- Token exchange takes `resource` too. The device flow takes it at the token endpoint only.

