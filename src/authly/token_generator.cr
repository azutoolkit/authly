module Authly
  module TokenGenerator
    abstract def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String? = nil) : String

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time) : String
      raise Error.unsupported_token_type if options
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint)
    end

    # The same, with an `act` claim (RFC 8693: who acts for the subject). A generator that does not override it
    # cannot issue a delegated token, and refuses one.
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?) : String
      raise Error.unsupported_token_type if act
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at)
    end

    # The same, for the resources the token is for (RFC 8707: `audience`, a string or an array, becomes `aud`). A
    # generator that does not override it cannot issue a token for a resource, and refuses one.
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?) : String
      raise Error.unsupported_token_type if audience
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at, act)
    end

    # The same, bound to the key of a DPoP proof (RFC 9449: `dpop_jkt`, its thumbprint, becomes `cnf.jkt`). A
    # generator that does not override it cannot bind a token to a key, and refuses one.
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?, dpop_jkt : String?) : String
      raise Error.unsupported_token_type if dpop_jkt
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at, act, audience)
    end

    abstract def generate_refresh_token(client_id : String, jti : String) : String

    # A refresh token that remembers who it was issued for, so the access token a refresh
    # produces is about the same subject. Generators that do not override it keep issuing
    # tokens for the client.
    def generate_refresh_token(client_id : String, jti : String, sub : String) : String
      generate_refresh_token(client_id, jti)
    end

    # A refresh token bound to the client it was issued to (`cid`), carrying the scope of the grant
    # (`scope`) and the id of the rotation family it belongs to (`fid`). Refreshing requires all three, so
    # a generator that does not override this method issues refresh tokens that cannot be redeemed.
    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String) : String
      generate_refresh_token(client_id, jti, sub)
    end

    # The same, ending with the family: `family_expires_at` is when the sign-in that began the family stops being
    # renewable (`fexp`, from `Configuration#refresh_absolute_ttl`), and no token of the family may outlive it. A
    # generator that does not override this method loses that limit.
    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time) : String
      generate_refresh_token(client_id, jti, sub, scope, family)
    end

    # The same, remembering the resources of the grant (RFC 8707, `res`), which a refresh may narrow but not widen.
    # A generator that does not override it issues refresh tokens bound to no resource.
    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time, resources : Array(String)) : String
      generate_refresh_token(client_id, jti, sub, scope, family, family_expires_at)
    end

    # The same, bound to the key of a DPoP proof (`jkt`): redeeming it takes a proof signed by that key. A generator
    # that does not override it cannot bind a refresh token, and refuses to.
    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time, resources : Array(String), jkt : String?) : String
      raise Error.unsupported_token_type if jkt
      generate_refresh_token(client_id, jti, sub, scope, family, family_expires_at, resources)
    end

    # The `cnf` claim (RFC 8705 / RFC 9449) binding a token to a client certificate and/or a DPoP key, nil for an
    # unbound token.
    def self.confirmation(cert_thumbprint : String?, dpop_jkt : String?) : Hash(String, String)?
      return unless cert_thumbprint || dpop_jkt

      cnf = {} of String => String
      cert_thumbprint.try { |thumbprint| cnf["x5t#S256"] = thumbprint }
      dpop_jkt.try { |thumbprint| cnf["jkt"] = thumbprint }
      cnf
    end

    abstract def store_token_metadata(jti : String, client_id : String, scope : String, sub : String, expires_at : Time, cert_thumbprint : String? = nil)
  end

  class JWTTokenGenerator
    include TokenGenerator

    def initialize(@config : Configuration = Authly.config)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String? = nil) : String
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, nil, Time.utc, @config.access_ttl.from_now)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time) : String
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at, nil)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?) : String
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at, act, nil)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?) : String
      generate_access_token(client_id, scope, sub, jti, cert_thumbprint, options, issued_at, expires_at, act, audience, nil)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?, dpop_jkt : String?) : String
      payload = {
        "sub"        => sub,
        "iss"        => @config.issuer,
        "token_type" => "access_token",
        "cid"        => client_id,
        "iat"        => issued_at.to_unix,
        "exp"        => expires_at.to_unix,
        "scope"      => scope,
        "jti"        => jti,
      } of String => (String | Int64 | Bool | Float64 | Hash(String, String) | JSON::Any)

      @config.token_audience.try { |default| payload["aud"] = default }
      audience.try { |resources| payload["aud"] = resources }
      act.try { |claim| payload["act"] = claim }

      TokenGenerator.confirmation(cert_thumbprint, dpop_jkt).try { |cnf| payload["cnf"] = cnf }

      if options
        payload["aud"] = options.audience
        options.additional_claims.each do |key, value|
          raise ArgumentError.new("Reserved token claim") if IssuanceOptions::RESERVED.includes?(key)
          payload[key] = value
        end
      end
      Authly.jwt_encode(payload, @config)
    end

    def generate_refresh_token(client_id : String, jti : String) : String
      generate_refresh_token(client_id, jti, client_id)
    end

    def generate_refresh_token(client_id : String, jti : String, sub : String) : String
      generate_refresh_token(client_id, jti, sub, "", jti)
    end

    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String) : String
      generate_refresh_token(client_id, jti, sub, scope, family, @config.refresh_absolute_ttl.from_now)
    end

    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time) : String
      generate_refresh_token(client_id, jti, sub, scope, family, family_expires_at, [] of String)
    end

    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time, resources : Array(String)) : String
      generate_refresh_token(client_id, jti, sub, scope, family, family_expires_at, resources, nil)
    end

    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time, resources : Array(String), jkt : String?) : String
      claims = {
        "jti"        => jti,
        "sub"        => sub,
        "cid"        => client_id,
        "scope"      => scope,
        "fid"        => family,
        "name"       => "refresh token",
        "token_type" => "refresh_token",
        "iat"        => Time.utc.to_unix,
        "iss"        => @config.issuer,
        "exp"        => {@config.refresh_ttl.from_now, family_expires_at}.min.to_unix,
        "fexp"       => family_expires_at.to_unix,
      } of String => String | Int64
      claims["res"] = resources.join(' ') unless resources.empty?
      jkt.try { |thumbprint| claims["jkt"] = thumbprint }
      Authly.jwt_encode(claims)
    end

    def store_token_metadata(jti : String, client_id : String, scope : String, sub : String, expires_at : Time, cert_thumbprint : String? = nil)
      # JWT tokens are self-contained, no need to store metadata
    end
  end

  class OpaqueTokenGenerator
    include TokenGenerator

    def initialize(@config : Configuration = Authly.config)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String? = nil) : String
      Random::Secure.hex(32)
    end

    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time) : String
      Random::Secure.hex(32)
    end

    # The `act` claim goes into the stored metadata (`AccessToken`), not into the token.
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?) : String
      Random::Secure.hex(32)
    end

    # The audience, too, goes into the stored metadata.
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?) : String
      Random::Secure.hex(32)
    end

    # And so does the key binding (`cnf`).
    def generate_access_token(client_id : String, scope : String, sub : String, jti : String, cert_thumbprint : String?, options : IssuanceOptions?, issued_at : Time, expires_at : Time, act : JSON::Any?, audience : JSON::Any?, dpop_jkt : String?) : String
      Random::Secure.hex(32)
    end

    def generate_refresh_token(client_id : String, jti : String) : String
      Random::Secure.hex(32)
    end

    # An opaque refresh token carries no claims, so there is nothing to bind in it.
    def generate_refresh_token(client_id : String, jti : String, sub : String, scope : String, family : String, family_expires_at : Time, resources : Array(String), jkt : String?) : String
      Random::Secure.hex(32)
    end

    def store_token_metadata(jti : String, client_id : String, scope : String, sub : String, expires_at : Time, cert_thumbprint : String? = nil)
      # Store metadata for opaque tokens
      payload = {} of String => (String | Int64 | Bool | Float64)
      payload["cid"] = client_id
      payload["scope"] = scope
      payload["sub"] = sub
      payload["iat"] = Time.utc.to_unix
      payload["exp"] = expires_at.to_unix
      payload["token_type"] = "access_token"
      @config.token_audience.try { |audience| payload["aud"] = audience }

      # Add certificate thumbprint if provided
      if cert_thumbprint
        payload["cnf"] = cert_thumbprint
      end

      @config.token_store.store(jti, payload)
    end
  end

  class TokenGeneratorFactory
    TOKEN_GENERATORS = {
      jwt:    JWTTokenGenerator.new,
      opaque: OpaqueTokenGenerator.new,
    }

    def self.create
      TOKEN_GENERATORS.fetch(Authly.config.token_strategy) do
        raise Error.unsupported_token_type
      end
    end
  end
end
