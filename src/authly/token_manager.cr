module Authly
  module TokenStrategy
    abstract def revoke(token : String)
    abstract def revoked?(token : String) : Bool
    abstract def valid?(token : String) : Bool
    abstract def introspect(token : String)
    # Whether the token was issued to the client `client_id` (its `cid`; an opaque refresh token
    # stored before it carried one names its client in `sub`).
    abstract def issued_to?(token : String, client_id : String) : Bool

    # The claims of `token` when it is an active access token (not a refresh token, not revoked, not expired),
    # nil otherwise. Token exchange reads the subject and actor tokens with it. A strategy that does not override
    # it knows no active token, so it can exchange none.
    def active_claims(token : String) : Hash(String, JSON::Any)?
      nil
    end
  end

  # What introspection adds for an active token beyond `active`, `scope`, `cid`, `exp` and `sub`.
  module IntrospectionClaims
    def self.merge(answer : Hash(String, String | Int64 | Bool | JSON::Any), claims : Hash(String, JSON::Any))
      {"act", "aud", "cnf"}.each { |name| claims[name]?.try { |value| answer[name] = value } }
      answer["token_type"] = "DPoP" if DPoP.bound_key(claims)
      claims["sub"]?.try(&.as_s?).try { |subject| Authly.config.introspection_username.try(&.call(subject)) }
        .try { |name| answer["username"] = name }
      answer
    end
  end

  class TokenStrategyFactory
    TOKEN_MANAGERS = {
      jwt:    JWTToken.new,
      opaque: OpaqueToken.new,
    }

    def self.create
      TOKEN_MANAGERS.fetch(Authly.config.token_strategy) do
        raise Error.unsupported_token_type
      end
    end
  end

  REFRESH_TOKEN = "refresh_token"

  class JWTToken
    include TokenStrategy

    def initialize
      @config = Authly.config
    end

    def revoke(token)
      decoded_token, _header = Authly.jwt_decode(token)
      jti = decoded_token["jti"].to_s
      TokenStore.revoke(@config.token_store, jti, decoded_token["exp"]?)
      revoke_family(decoded_token)
    end

    # Revoking a refresh token ends everything it was rotated into, not only itself.
    private def revoke_family(claims)
      return unless claims["token_type"]?.try(&.as_s?) == REFRESH_TOKEN

      claims["fid"]?.try(&.as_s?).try { |family| RefreshToken.revoke_family(family) }
    end

    def issued_to?(token : String, client_id : String) : Bool
      claims, _header = Authly.jwt_decode(token)
      claims["cid"]?.try(&.as_s?) == client_id
    rescue JWT::DecodeError
      false
    end

    def revoked?(token : String) : Bool
      decoded_token, _header = Authly.jwt_decode(token)
      jti = decoded_token["jti"].to_s
      @config.token_store.revoked?(jti)
    end

    def valid?(token) : Bool
      decoded_token, _header = Authly.jwt_decode(token)
      return false unless decoded_token["token_type"]?.try(&.as_s?) == "access_token"
      return false if revoked?(token)

      exp = decoded_token["exp"].to_s.to_i64
      Time.utc.to_unix < exp
    rescue e : JWT::DecodeError
      Log.debug { "Invalid token (#{e.class})" }
      false
    end

    def introspect(token : String)
      # Decode the JWT, verify the signature and expiration
      payload, _header = Authly.jwt_decode(token)

      # A refresh token is not an access token (it is redeemed at the token endpoint only)
      return {"active" => false} unless payload["token_type"]?.try(&.as_s?) == "access_token"

      # Check if the token is revoked
      if revoked?(token)
        return {"active" => false}
      end

      # Check if the token is expired (exp claim is typically in seconds since epoch)
      if Time.local.to_unix > payload["exp"].to_s.to_i64
        return {"active" => false, "exp" => payload["exp"].as_i64}
      end

      # Return authly access token
      answer = {
        "active" => true,
        "scope"  => payload["scope"].as_s,
        "cid"    => payload["cid"].as_s,
        "exp"    => payload["exp"].as_i64,
        "sub"    => payload["sub"].as_s,
      } of String => String | Int64 | Bool | JSON::Any
      IntrospectionClaims.merge(answer, payload.as_h)
    rescue JWT::DecodeError
      {"active" => false}
    end

    def active_claims(token : String) : Hash(String, JSON::Any)?
      claims, _header = Authly.jwt_decode(token)
      return unless valid?(token)
      claims.as_h?
    rescue JWT::DecodeError
      nil
    end
  end

  class OpaqueToken
    include TokenStrategy

    def initialize
      @config = Authly.config
    end

    # Read at use, not at construction: the strategies are built once, before an app has
    # configured its own store.
    private def token_store : TokenStore
      @config.token_store
    end

    def revoke(token)
      token_store.revoke(token)
    end

    private def refresh_token?(payload) : Bool
      payload["token_type"]?.to_s == REFRESH_TOKEN
    end

    def revoked?(token) : Bool
      token_store.revoked?(token)
    end

    def issued_to?(token : String, client_id : String) : Bool
      payload = token_store.fetch(token)
      return false unless payload

      owner = payload["cid"]? || (payload["sub"]? if refresh_token?(payload))
      !owner.nil? && owner.to_s == client_id
    rescue KeyError
      false
    end

    def valid?(token) : Bool
      return false if token_store.revoked?(token)

      payload = token_store.fetch(token)
      return false if payload.nil? || refresh_token?(payload)

      exp_value = payload["exp"]
      exp = exp_value.is_a?(Int64) ? exp_value : exp_value.to_s.to_i64
      Time.utc.to_unix < exp
    rescue Error | KeyError | ArgumentError
      false
    end

    def introspect(token : String)
      payload = token_store.fetch(token)
      return {"active" => false} if payload.nil? || refresh_token?(payload)

      # Check if token is expired
      exp_value = payload["exp"]
      exp = exp_value.is_a?(Int64) ? exp_value : exp_value.to_s.to_i64
      if Time.utc.to_unix > exp
        return {"active" => false, "exp" => exp}
      end

      # Return OAuth2 compliant introspection response
      scope_value = payload["scope"]
      cid_value = payload["cid"]
      sub_value = payload["sub"]

      answer = {
        "active" => true,
        "scope"  => scope_value.is_a?(String) ? scope_value : scope_value.to_s,
        "cid"    => cid_value.is_a?(String) ? cid_value : cid_value.to_s,
        "exp"    => exp,
        "sub"    => sub_value.is_a?(String) ? sub_value : sub_value.to_s,
      } of String => String | Int64 | Bool | JSON::Any
      IntrospectionClaims.merge(answer, claims_of(payload))
    rescue Error
      {"active" => false}
    rescue
      {"active" => false}
    end

    def active_claims(token : String) : Hash(String, JSON::Any)?
      return unless valid?(token)
      token_store.fetch(token).try { |payload| claims_of(payload) }
    rescue Error | KeyError | ArgumentError
      nil
    end

    # The stored metadata as claims; `act`, `cnf`, and an `aud` of several resources, are stored as their JSON text.
    private def claims_of(payload) : Hash(String, JSON::Any)
      claims = {} of String => JSON::Any
      payload.each do |name, value|
        claims[name.to_s] = stored_json?(name, value) ? JSON.parse(value.to_s) : JSON.parse(value.to_json)
      end
      claims
    end

    private def stored_json?(name, value) : Bool
      name == "act" || (name == "cnf" && value.to_s.starts_with?('{')) || (name == "aud" && value.to_s.starts_with?('['))
    end
  end

  class TokenManager
    def self.instance
      @@instance ||= new
    end

    def initialize(
      @config = Authly.config,
      @token_manager : TokenStrategy? = nil,
    )
    end

    private def token_manager : TokenStrategy
      @token_manager || TokenStrategyFactory.create
    end

    def revoke(token)
      token_manager.revoke(token)
    end

    def revoked?(token)
      token_manager.revoked?(token)
    end

    def valid?(token)
      token_manager.valid?(token)
    end

    def introspect(token : String)
      token_manager.introspect(token)
    end

    def issued_to?(token : String, client_id : String) : Bool
      token_manager.issued_to?(token, client_id)
    end

    def active_claims(token : String) : Hash(String, JSON::Any)?
      token_manager.active_claims(token)
    end
  end
end
