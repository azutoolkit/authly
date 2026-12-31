---
description: Signatures and contracts for Authly's Crystal modules, structs, classes, and store interfaces.
icon: code
---

# Crystal API, Grants & Store Interfaces

This document lists the primary Crystal modules, structs, classes, and interfaces in `Authly`.

---

## Top-Level `Authly` Module (`src/authly.cr`)

<!-- skip: signatures, not a program -->
```crystal title="src/authly.cr"
module Authly
  def self.configure(& : Configuration -> _)
  def self.config : Configuration
  def self.clients : AuthorizableClient
  def self.owners : AuthorizableOwner

  # Generate an authorization code or implicit token for `response_type` ("code" or "token")
  def self.code(response_type, *args)

  # Execute a grant strategy and issue an AccessToken
  def self.access_token(grant_type : String, **args) : AccessToken

  # Encode and decode JWTs using Authly.config
  def self.jwt_encode(payload, configuration : Configuration = config) : String
  def self.jwt_decode(token : String) : Tuple
  def self.jwt_decode(token : String, secret_key : String) : Tuple
  def self.decode_with(token : String, configuration : Configuration) : Tuple

  # Token lifecycle management via TokenManager
  def self.revoke(token : String)
  def self.revoked?(token : String) : Bool
  def self.valid?(token : String) : Bool
  def self.introspect(token : String)
end
```

---

## Client & Owner Interfaces

{% tabs %}
{% tab title="Authly::AuthorizableClient" %}
<!-- skip: signatures, not a program -->
```crystal title="src/authly/authorizable_client.cr"
module Authly::AuthorizableClient
  abstract def valid_redirect?(client_id : String, redirect_uri : String) : Bool
  abstract def authorized?(client_id : String, client_secret : String)
  abstract def allowed_scopes?(client_id : String, scopes : String) : Bool

  # Every grant asks it before it issues a token.
  abstract def allowed_grant_type?(client_id : String, grant_type : String) : Bool

  def valid_client?(client_id : String) : Bool
  def client_public_key(client_id : String) : String?
  def jarm_required?(client_id : String) : Bool
  def jarm_signing_algorithm(client_id : String) : String?
  def jarm_encryption_algorithm(client_id : String) : String?
  def jarm_encryption_encoding(client_id : String) : String?

  def verify_challenge_response?(
    challenge : String,
    response : String,
    client_id : String = "",
    key_id : String? = nil,
    algorithm : String? = nil,
  ) : Bool
end
```
{% endtab %}

{% tab title="Authly::AuthorizableOwner" %}
<!-- skip: signatures, not a program -->
```crystal title="src/authly/authorizable_owner.cr"
module Authly::AuthorizableOwner
  abstract def authorized?(username : String, password : String) : Bool
  abstract def id_token(user_id : String) : Hash(String, String | Int64)

  # Social sign-in: the owner id for a provider profile, or nil to refuse it.
  def resolve_social_owner(profile : SocialProfile) : String?

  def verify_challenge_response?(
    challenge : String,
    response : String,
    identifier : String? = nil,
    username : String? = nil,
    owner_id : String? = nil,
    key_id : String? = nil,
    algorithm : String? = nil,
  ) : Bool
end
```
{% endtab %}
{% endtabs %}

---

## Store Interfaces

{% tabs %}
{% tab title="TokenStore" %}
<!-- skip: signatures, not a program -->
```crystal title="src/authly/token_store.cr"
module Authly::TokenStore
  abstract def store(token_id : String, payload)
  abstract def fetch(token_id : String)
  abstract def revoke(token_id : String)
  abstract def revoked?(token_id : String) : Bool
  abstract def valid?(token_id : String) : Bool

  def revoke(token_id : String, ttl : Time::Span)
  def consume(token_id : String) : Bool
  def consume(token_id : String, ttl : Time::Span) : Bool
end
```
{% endtab %}

{% tab title="ChallengeStore & Challenge" %}
<!-- skip: signatures, not a program -->
```crystal title="src/authly/challenge_store.cr"
struct Authly::Challenge
  include JSON::Serializable

  property challenge_id : String
  property challenge : String
  property client_id : String
  property username : String?
  property owner_id : String?
  property key_id : String?
  property expires_at : Time
  property? consumed : Bool = false
  property attempts : Int32 = 0

  def initialize(
    @challenge_id : String,
    @challenge : String,
    @client_id : String,
    @expires_at : Time,
    @username : String? = nil,
    @owner_id : String? = nil,
    @key_id : String? = nil,
    @consumed : Bool = false,
    @attempts : Int32 = 0,
  )

  def self.generate(
    client_id : String,
    ttl : Time::Span = Authly.config.challenge_ttl,
    username : String? = nil,
    owner_id : String? = nil,
    key_id : String? = nil,
  ) : Challenge

  def expired? : Bool
  def expires_in : Int32
  def identifier : String?
end

module Authly::ChallengeStore
  abstract def store(challenge : Challenge) : Challenge
  abstract def fetch(challenge_id : String) : Challenge?
  abstract def consume!(challenge_id : String) : Challenge?
  abstract def delete(challenge_id : String) : Bool
  abstract def cleanup_expired : Nil

  def store(challenge_id : String, challenge : Challenge) : Challenge
  def valid?(challenge_id : String) : Bool
  def record_attempt!(challenge_id : String, max_attempts : Int32 = 1) : Challenge
end
```
{% endtab %}

{% tab title="StateStore, PARStore, DeviceCodeStore & AttemptLimiter" %}
<!-- skip: signatures, not a program -->
```crystal
module Authly::StateStore
  abstract def store(state : String, ttl : Time::Span = 5.minutes)
  abstract def valid?(state : String) : Bool
  abstract def consume(state : String) : Bool
end

module Authly::PARStore
  abstract def store(request_uri : String, params : Hash(String, String), client_id : String, ttl : Time::Span = 90.seconds)
  abstract def fetch(request_uri : String) : PARData?
  abstract def consume(request_uri : String) : Bool
  abstract def valid?(request_uri : String) : Bool
end

module Authly::DeviceCodeStore
  abstract def store(device_code : String, data : DeviceCodeData)
  abstract def fetch(device_code : String) : DeviceCodeData?
  abstract def fetch_by_user_code(user_code : String) : DeviceCodeData?
  abstract def update(device_code : String, data : DeviceCodeData)
  abstract def delete(device_code : String)
end

# With `verified`, whoever approves a device may also set:
#   resources        : Array(String)?  what the token is for (its `aud`)
#   token_expires_at : Time?           when the token must end; it then has no refresh token
struct Authly::DeviceCodeData
end

module Authly::AttemptLimiter
  abstract def exceeded?(key : String, limit : Int32) : Bool
  abstract def increment(key : String, window : Time::Span) : Int32
  def record(key : String, window : Time::Span)
end
```
{% endtab %}
{% endtabs %}

---

## Token Exchange (`Authly::TokenExchange`, RFC 8693)

The grant `urn:ietf:params:oauth:grant-type:token-exchange` trades a person's access token for a delegated one
whose `act` claim names the agent acting for them. The recipe is in
[Delegate to Agents with Token Exchange](../how-to/delegate-to-agents.md).

<!-- skip: signatures, not a program -->
```crystal title="src/authly/grants/token_exchange.cr"
class Authly::TokenExchange
  include GrantStrategy

  GRANT_TYPE        = "urn:ietf:params:oauth:grant-type:token-exchange"
  ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
  JWT_TOKEN_TYPE    = "urn:ietf:params:oauth:token-type:jwt"
  MAX_ACTORS        = 8

  def initialize(client_id : String, client_secret : String, subject_token : String, subject_token_type : String,
                 actor_token = "", actor_token_type = "", requested_token_type = "", scope = "")
end

# What `Configuration#may_act` is asked.
record Authly::MayActRequest, subject : String, actor : String, client_id : String, scopes : Array(String)

module Authly::GrantStrategy
  # Hooks a grant overrides to shape the token (token exchange does):
  def actor_claim : JSON::Any?      # the `act` claim (nil)
  def not_after : Time?             # the latest the token may expire (nil)
  def issues_refresh? : Bool?       # nil: as the configuration says
  def issued_token_type : String?   # added to the answer (nil)
  def id_token? : Bool              # whether an `openid` scope gets an ID token (true)
end

module Authly::TokenStrategy
  # The claims of an active access token, nil otherwise. A custom strategy that does not override it can
  # exchange no token.
  def active_claims(token : String) : Hash(String, JSON::Any)?
end
```

`IssuanceOptions` reserves the `act` claim; `may_act` may be set there, as the `sub` of the one actor allowed.

---

## Resource Indicators (`Authly::Resource`, RFC 8707)

<!-- skip: signatures, not a program -->
```crystal title="src/authly/resource.cr"
module Authly::Resource
  def self.parse(values : Enumerable(String)) : Array(String)  # raises invalid_target
  def self.valid?(value : String) : Bool                       # absolute URI, a host, no fragment
  def self.allowed?(client_id : String, resources : Array(String)) : Bool
  def self.grant(client_id : String, requested : Array(String), bound : Array(String)?) : Array(String)
  def self.audience(resources : Array(String)) : JSON::Any?    # a string for one, an array for several
end

module Authly::GrantStrategy
  def bound_resources : Array(String)?  # the code's or the refresh token's resources (nil)
  def resources : Array(String)         # checked on first call; grants that use something up ask first
end
```

A custom `TokenGenerator` issues tokens for a resource by overriding the `generate_access_token` overload that
takes `audience : JSON::Any?`, and keeps a refresh token's resources (`res`) by overriding the
`generate_refresh_token` overload that takes `resources`.

---

## DPoP (`Authly::DPoP`, RFC 9449)

<!-- skip: signatures, not a program -->
```crystal title="src/authly/dpop.cr"
module Authly::DPoP
  record Proof, jkt : String, jti : String, htm : String, htu : String, iat : Time, ath : String?

  # Raises InvalidProof (NonceRequired, a kind of it, for want of a current nonce); with access_token the proof must carry its hash (ath).
  def self.verify_proof(proof : String, method : String, url : String, access_token : String? = nil,
                        configuration = Authly.config, now = Time.utc) : Proof
  # A resource request: one DPoP header, for its method and url, with the token's hash, by the key in cnf.jkt.
  def self.verify_resource_request(request : HTTP::Request, token : String, claims : Hash(String, JSON::Any),
                                   url : String, configuration = Authly.config) : Proof
  def self.bound_key(claims : Hash(String, JSON::Any)) : String?   # cnf.jkt
  def self.request_url(request : HTTP::Request, base_url : String) : String
  def self.thumbprint(jwk : Hash(String, JSON::Any)) : String     # RFC 7638, SHA-256
  def self.ath(access_token : String) : String
  def self.nonce(configuration = Authly.config, now = Time.utc) : String
  def self.nonce_valid?(nonce : String, configuration = Authly.config, now = Time.utc) : Bool
  # Sets DPoP-Nonce and Cache-Control: no-store, when config.require_dpop_nonce.
  def self.offer_nonce(context : HTTP::Server::Context, configuration = Authly.config) : Nil
end

module Authly::GrantStrategy
  def presented_jkt=(jkt : String?)  # the key of the token request's proof, set before authorized?
end
```

A custom `TokenGenerator` binds tokens to a key by overriding the `generate_access_token` overload that takes
`dpop_jkt : String?` (it becomes `cnf.jkt`) and the `generate_refresh_token` overload that takes `jkt`. A generator
that does not refuses a request with a proof (`unsupported_token_type`) rather than issue an unbound token.

---

## Cryptographic Challenge Verifier (`Authly::ChallengeVerifier`)

<!-- skip: signatures, not a program -->
```crystal title="src/authly/challenge_verifier.cr"
module Authly::ChallengeVerifier
  def self.verify?(
    challenge : String,
    response : String,
    public_key : String? = nil,
    secret : String? = nil,
    algorithm : String? = nil,
  ) : Bool

  def self.verify_hmac?(
    challenge : String,
    response : String,
    secret : String,
    digest_algorithm : OpenSSL::Algorithm = OpenSSL::Algorithm::SHA256,
  ) : Bool

  def self.verify_asymmetric?(
    challenge : String,
    response : String,
    public_key : String,
    algorithm : String? = nil,
  ) : Bool
end
```

---

## Resource Server Handlers & Claims

### `Authly::Handler::Bearer`
<!-- skip: signatures, not a program -->
```crystal title="src/authly/handlers/bearer_handler.cr"
Authly::Handler::Bearer.new(
  verifier : TokenVerifier = StrategyTokenVerifier.new,
  realm : String = "authly",
  allow_query_token : Bool = false,
  prefixes : Array(String)? = nil,
  except : Array(String) = [] of String,
  except_exact : Array(String) = [] of String,
  pass_preflight : Bool = false,
  dpop_url : String? = nil,  # the server's public address: accept `Authorization: DPoP` with a proof
)
```

A token bound to a DPoP key is refused with the `Bearer` scheme. With `dpop_url` the `DPoP` scheme is accepted,
and its proof checked with `DPoP.verify_resource_request` (for `dpop_url` + the request's path).

### `Authly::Handler::RequireScope`
<!-- skip: signatures, not a program -->
```crystal title="src/authly/handlers/require_scope_handler.cr"
Authly::Handler::RequireScope.all(*scopes : String, realm : String = "authly", prefixes : Array(String)? = nil, except : Array(String) = [] of String, except_exact : Array(String) = [] of String, pass_preflight : Bool = false)
Authly::Handler::RequireScope.any(*scopes : String, realm : String = "authly", prefixes : Array(String)? = nil, except : Array(String) = [] of String, except_exact : Array(String) = [] of String, pass_preflight : Bool = false)
```

### `Authly::Claims`
Retrieved via `context.authly_claims` (`Authly::Claims?`) or `context.authly_claims!` (`Authly::Claims`):
- `claims.subject : String?`
- `claims.client_id : String?`
- `claims.scopes : Array(String)`
- `claims.scope?(name : String) : Bool`
- `claims[claim : String] : JSON::Any`
- `claims[claim : String]? : JSON::Any?`
