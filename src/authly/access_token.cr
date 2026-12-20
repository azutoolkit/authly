module Authly
  struct AccessToken
    include JSON::Serializable

    # The subject the token was issued for: the resource owner, or the client itself for
    # the client credentials grant. A token whose grant identifies nobody gets a random one,
    # so that no two unrelated subjects ever share a `sub`.
    getter sub : String
    # The JWT ID (jti), used to track and revoke individual tokens
    getter jti : String
    getter access_token : String
    # `DPoP` for a token bound to the key of a DPoP proof (RFC 9449), `Bearer` otherwise.
    getter token_type : String = "Bearer"
    getter scope : String
    # Lifetime in seconds, as RFC 6749 section 5.1 defines `expires_in`.
    getter expires_in : Int64
    # Absolute expiry as a Unix timestamp (the `exp` claim).
    @[JSON::Field(ignore: true)]
    getter expires_at : Int64
    getter? revoked : Bool = false
    @[JSON::Field(emit_null: false)]
    getter refresh_token : String? = nil
    @[JSON::Field(emit_null: false)]
    getter id_token : String? = nil
    # The `issued_token_type` of a token exchange (RFC 8693), absent otherwise.
    @[JSON::Field(emit_null: false)]
    getter issued_token_type : String? = nil
    @[JSON::Field(ignore: true)]
    getter client_id : String
    # The token's `act` claim (RFC 8693), when it was issued to an actor for the subject.
    @[JSON::Field(ignore: true)]
    getter act : JSON::Any? = nil

    def self.jwt(client_id, scope, id_token)
      new(client_id, scope, id_token).to_json
    end

    # `family` is the rotation family of the refresh token this one replaces (a new one when nil);
    # `refresh_scope` is the scope the refresh token keeps granting (`scope` when nil), which stays
    # the original one when an access token was narrowed on refresh. `family_expires_at` is the end of that family
    # (a new family ends `refresh_absolute_ttl` from now).
    # `act` is the token's `act` claim, `not_after` the latest it may expire, `refresh` whether it comes with a
    # refresh token (nil: as `options` or the configuration say) and `issued_token_type` what the answer calls it.
    # `resources` (RFC 8707) become the token's `aud` (unless `options` names one); `refresh_resources` are the ones
    # the refresh token keeps granting (`resources` when nil). `dpop_jkt` is the thumbprint of the DPoP key both
    # tokens are bound to (RFC 9449), nil for bearer tokens.
    def initialize(@client_id : String, @scope : String, @id_token : String? = nil, cert_thumbprint : String? = nil, subject : String? = nil,
                   family : String? = nil, refresh_scope : String? = nil, family_expires_at : Time? = nil, options : IssuanceOptions? = nil,
                   *, @act : JSON::Any? = nil, not_after : Time? = nil, refresh : Bool? = nil, @issued_token_type : String? = nil,
                   resources : Array(String) = [] of String, refresh_resources : Array(String)? = nil, dpop_jkt : String? = nil)
      @token_type = "DPoP" if dpop_jkt
      issued_at = Time.utc
      expiry = self.class.expiry(issued_at, options, not_after)
      @expires_at = expiry.to_unix
      @expires_in = @expires_at - issued_at.to_unix
      raise ArgumentError.new("Expiration must be in the future") unless @expires_in > 0
      @sub = subject || Random::Secure.hex(32)
      @jti = Random::Secure.hex(32)
      generator = TokenGeneratorFactory.create
      audience = Resource.audience(resources)
      @access_token = generator.generate_access_token(@client_id, @scope, sub, @jti, cert_thumbprint, options, issued_at, expiry, @act, audience, dpop_jkt)

      refresh_jti = Random::Secure.hex(32)
      if self.class.refresh?(refresh, options)
        @refresh_token = generator.generate_refresh_token(
          @client_id, refresh_jti, subject || @client_id, refresh_scope || @scope, family || Random::Secure.hex(16),
          family_expires_at || Authly.config.refresh_absolute_ttl.from_now, refresh_resources || resources, dpop_jkt)
      end

      if Authly.config.token_strategy == :opaque
        store_opaque_metadata(issued_at, expiry, TokenGenerator.confirmation(cert_thumbprint, dpop_jkt), options, refresh_jti, audience)
      else
        # For JWT tokens, no need to store metadata (self-contained)
        generator.store_token_metadata(@jti, @client_id, @scope, sub, expiry, cert_thumbprint)
      end
    end

    # When the token expires: as `options` say (`access_ttl` from now without them), and never after `not_after`.
    protected def self.expiry(issued_at : Time, options : IssuanceOptions?, not_after : Time?) : Time
      expiry = options.try(&.expires_at) || issued_at + Authly.config.access_ttl
      not_after ? {expiry, not_after}.min : expiry
    end

    # Whether a refresh token comes with it: as the grant says, else as `options` or the configuration say.
    protected def self.refresh?(refresh : Bool?, options : IssuanceOptions?) : Bool
      return refresh unless refresh.nil?
      options ? options.issue_refresh? : Authly.config.issue_refresh_tokens?
    end

    # Store metadata for opaque tokens (use access_token as key)
    private def store_opaque_metadata(issued_at : Time, expires_at : Time, confirmation : Hash(String, String)?, options : IssuanceOptions?, refresh_jti : String, audience : JSON::Any?)
      access_payload = {} of String => (String | Int64 | Bool | Float64)
      access_payload["cid"] = @client_id
      access_payload["scope"] = @scope
      access_payload["sub"] = sub
      access_payload["iat"] = issued_at.to_unix
      access_payload["exp"] = expires_at.to_unix
      access_payload["token_type"] = "access_token"
      Authly.config.token_audience.try { |default| access_payload["aud"] = default }
      # Several resources are kept as their JSON array (`OpaqueToken#active_claims` reads it back).
      audience.try { |aud| access_payload["aud"] = aud.as_s? || aud.to_json }
      access_payload["jti"] = @jti
      # The store keeps scalars: the claim is kept as its JSON text (`OpaqueToken#active_claims` reads it back).
      @act.try { |claim| access_payload["act"] = claim.to_json }

      # The binding (`cnf`) is kept as its JSON text too.
      confirmation.try { |cnf| access_payload["cnf"] = cnf.to_json }

      if options
        access_payload["aud"] = options.audience
        options.additional_claims.each do |key, value|
          raise ArgumentError.new("Reserved token claim") if IssuanceOptions::RESERVED.includes?(key)
          access_payload[key] = value
        end
      end
      Authly.config.token_store.store(@access_token, access_payload)

      if refresh = @refresh_token
        # Store refresh token metadata for opaque tokens
        refresh_payload = {} of String => (String | Int64 | Bool | Float64)
        refresh_payload["cid"] = @client_id
        refresh_payload["sub"] = @client_id
        refresh_payload["iat"] = Time.utc.to_unix
        refresh_payload["exp"] = Authly.config.refresh_ttl.from_now.to_unix
        refresh_payload["token_type"] = "refresh_token"
        refresh_payload["jti"] = refresh_jti
        Authly.config.token_store.store(refresh, refresh_payload)
      end
    end
  end
end
