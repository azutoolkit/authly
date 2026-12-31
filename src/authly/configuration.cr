require "http/server"

module Authly
  # Resolves the signed-in resource owner of a request: the subject id, or nil when nobody is signed in.
  alias OwnerAuthenticator = Proc(HTTP::Server::Context, String?)

  # Where to send a request that has no signed-in resource owner, e.g. the host's login page.
  alias LoginRedirect = Proc(HTTP::Server::Context, String)

  # The address (or other identity) a request counts as for rate limits; nil when unknown.
  alias AttemptSource = Proc(HTTP::Server::Context, String?)

  alias RegistrationAuthenticator = Proc(HTTP::Server::Context, Bool)

  class Configuration
    # The authorization endpoint (`/oauth/authorize`) and the device verification page (`/device`) act on
    # behalf of a resource owner, and Authly does not own the login. The host application supplies the
    # signed-in owner here, from its own session. It is the ONLY source of the subject: `user_id` and
    # `consent` request parameters are never read. While it is unset those endpoints refuse every request.
    property authenticate_user : OwnerAuthenticator? = nil
    property render_consent : Proc(HTTP::Server::Context, AuthorizationRequest, String, String, Nil)? = nil
    property userinfo : Proc(String, Hash(String, JSON::Any))? = nil
    # Trusted host callback; never populated from OAuth request parameters.
    property issuance_options : Proc(String, String, IssuanceOptions)? = nil
    property? issue_refresh_tokens : Bool = true
    property grant_types : Array(String) = %w[authorization_code client_credentials password refresh_token implicit urn:ietf:params:oauth:grant-type:device_code challenge_response urn:ietf:params:oauth:grant-type:challenge social urn:ietf:params:oauth:grant-type:social urn:ietf:params:oauth:grant-type:token-exchange]
    property signing_key_id : String? = nil
    property verification_keys : Hash(String, String) = {} of String => String

    # Optional. When nobody is signed in, redirect to the URL this returns (a login page that sends the
    # owner back afterwards) instead of answering 401 `login_required`.
    property login_url : LoginRedirect? = nil

    # How long a consent form (and its anti-CSRF token) stays valid.
    property consent_ttl : Time::Span = 10.minutes

    property issuer : String = "The Authority Server Provider"
    property secret_key : String = Random::Secure.hex(16)
    # The key tokens are verified with. For HMAC algorithms (the default) it has to be the
    # signing key, so it follows `secret_key` until it is set to something else, such as the
    # public half of an asymmetric pair.
    setter public_key : String?
    property refresh_ttl : Time::Span = 1.day
    # How long a refresh token family (the chain of tokens one sign-in yields through rotation) may be renewed
    # in all, counted from the sign-in: no refresh token outlives it, however often it is rotated.
    property refresh_absolute_ttl : Time::Span = 30.days
    property code_ttl : Time::Span = 5.minutes
    property access_ttl : Time::Span = 1.hour
    # The longest a token issued by token exchange (RFC 8693) lives; never past the token it was exchanged for.
    property token_exchange_ttl : Time::Span = 15.minutes
    # Resource indicators (RFC 8707): the resources (absolute URIs) each client may ask a token for, by client id.
    # A token asked for a resource becomes a token for it (`aud`); a client with no entry may ask for none.
    property resources : Hash(String, Array(String)) = {} of String => Array(String)
    # Whether an agent may act for a person, for a subject token without a `may_act` claim (RFC 8693 token
    # exchange). Unset, nobody may: a client allowed the grant type still needs this, or `may_act` in the token.
    property may_act : Proc(MayActRequest, Bool)? = nil
    # What introspection calls the person behind a token (`username`, RFC 7662), by the token's `sub`. Unset, or for
    # nil, the answer has no name.
    property introspection_username : Proc(String, String?)? = nil
    property owners : AuthorizableOwner = Owners.new
    property clients : AuthorizableClient = Clients.new
    property token_store : TokenStore = InMemoryStore.new
    property algorithm : JWT::Algorithm = JWT::Algorithm::HS256
    property token_strategy : Symbol = :jwt
    property state_store : StateStore = InMemoryStateStore.new
    property device_code_store : DeviceCodeStore = InMemoryDeviceCodeStore.new

    # Throttles guessing at the device verification page. Share it between nodes, and make its `increment` atomic
    # (see `AttemptLimiter`).
    property attempt_limiter : AttemptLimiter = InMemoryAttemptLimiter.new

    # Throttles failed authentications at the registration endpoint. A limiter of its own, so that a flood of failed
    # registrations from many sources cannot fill the device limiter (a full limiter refuses every new key).
    property registration_limiter : AttemptLimiter = InMemoryAttemptLimiter.new

    # Who a request counts as for `attempt_limiter` and `registration_limiter`: the client address by default. Behind a reverse proxy that is
    # the proxy, so return the address your proxy vouches for (or nil to count by account only).
    property attempt_source : AttemptSource = ->(context : HTTP::Server::Context) { context.request.remote_address.try(&.as?(Socket::IPAddress).try(&.address)) }

    # User code lookups one signed-in owner, and one source, may make at the device page per window (an approval is two).
    property device_attempt_limit : Int32 = 10
    property device_attempt_window : Time::Span = 15.minutes

    # The `aud` of the access tokens issued, i.e. which API they are for. Defaults to `base_url`.
    # A resource server that sets the same `audience` on its verifier refuses tokens meant for others.
    property access_token_audience : String? = nil

    # Blank counts as unset: with neither an audience nor a `base_url`, tokens carry no `aud`.
    def token_audience : String?
      access_token_audience.presence || base_url.presence
    end

    def public_key : String
      @public_key || secret_key
    end

    # PKCE Enforcement
    property? enforce_pkce : Bool = false
    property? enforce_pkce_s256 : Bool = false

    # OpenID Connect Configuration
    property base_url : String = "http://localhost:8080"

    # Dynamic Client Registration
    property? allow_dynamic_registration : Bool = false
    property registration_access_token : String? = nil
    property authenticate_registration : RegistrationAuthenticator? = nil
    property registration_grant_types : Array(String) = ["authorization_code", "refresh_token"]
    property registration_response_types : Array(String) = ["code"]
    property registration_scopes : Array(String) = [] of String
    property registration_max_body : Int32 = 16 * 1024
    # Failed authentications per source per window; requests with valid credentials are not counted.
    property registration_rate_limit : Int32 = 10
    property registration_rate_window : Time::Span = 1.hour
    property client_store : ClientStore = InMemoryClientStore.new

    # Certificate-Bound Tokens (mTLS)
    property? require_certificate_bound_tokens : Bool = false
    property trusted_ca_certificates : Array(String) = [] of String

    # DPoP (RFC 9449): the algorithms a proof may be signed with (any of `DPoP::KEY_TYPES`), how far its `iat` may
    # be from now, whether the token endpoint refuses a request without a proof, and where proofs already used are
    # counted (share it between nodes).
    property dpop_signing_algorithms : Array(String) = %w[ES256 EdDSA]
    property dpop_proof_ttl : Time::Span = 5.minutes
    property? require_dpop : Bool = false
    property dpop_replay_limiter : AttemptLimiter = InMemoryAttemptLimiter.new
    # Whether a DPoP proof must carry a nonce the server gave out in `DPoP-Nonce`, how long one is good for, and the
    # secret it is signed with (nil or empty: `secret_key`). Nodes that answer for one address must share that secret.
    property? require_dpop_nonce : Bool = false
    property dpop_nonce_ttl : Time::Span = 5.minutes
    property dpop_nonce_secret : String? = nil

    # Pushed Authorization Requests (PAR)
    property par_store : PARStore = InMemoryPARStore.new
    property par_ttl : Time::Span = 90.seconds
    property? require_par : Bool = false

    # Challenge-Response Authentication
    property challenge_store : ChallengeStore = InMemoryChallengeStore.new
    property challenge_ttl : Time::Span = 60.seconds
    property challenge_max_attempts : Int32 = 1

    # Social Sign-In Authentication
    property social_providers : Hash(String, Social::Provider) = {} of String => Social::Provider
    property social_owner_resolver : Proc(SocialProfile, String?)? = nil
    property on_social_authenticated : Proc(HTTP::Server::Context, SocialProfile, String, AccessToken?, Nil)? = nil
    property social_http_client : Social::HttpClient = Social::StdlibHttpClient.new
    property social_state_ttl : Time::Span = 10.minutes
    # The upstream providers' ID-token signing keys.
    property social_jwks_cache : Social::JwksCache = Social::JwksCache.new
    # Whether a social identity with a verified email signs in as the owner that has that email. Off: only an
    # identity already stored for an owner (`provider` + `uid`) matches, and linking a new one is the
    # application's decision (`social_owner_resolver`). On, whoever controls that address at any registered
    # provider controls the account.
    property? social_link_by_verified_email : Bool = false
    # Whether the redirect flow must end in the browser that started it (a cookie set at the start is
    # required at the callback). Off only for callers that follow the redirects without a cookie jar.
    property? social_bind_browser : Bool = true

    def register_social_provider(provider : Social::Provider) : Social::Provider
      @social_providers[provider.name] = provider
    end

    # JWT Secured Authorization Response Mode (JARM)
    property jarm_signing_key : String? = nil
    property jarm_signing_alg : JWT::Algorithm = JWT::Algorithm::RS256
    property jarm_encryption_key : String? = nil
    property jarm_encryption_alg : String? = nil
    property jarm_encryption_enc : String? = nil
    property default_jarm_response_mode : String? = nil
    property jarm_lifetime : Time::Span = 10.minutes
  end
end
