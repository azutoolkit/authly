require "uri"

module Authly
  class AuthorizationCode
    include GrantStrategy

    getter client_id : String,
      client_secret : String,
      redirect_uri : String,
      verifier : String,
      challenge : String,
      method : String,
      code : String

    def initialize(
      @client_id, @client_secret, @redirect_uri, @code = "", @verifier = "",
    )
      @challenge = ""
      @method = ""
      @jti = ""
      @exp = nil.as(JSON::Any?)
      @user_id = ""
      @code_resources = [] of String
      @code_jkt = nil.as(String?)
    end

    # The resources the code was issued for (RFC 8707), when the authorization request named any.
    def bound_resources : Array(String)?
      @code_resources unless @code_resources.empty?
    end

    # The user the code was issued to; nobody when it was issued without one.
    def subject : String?
      @user_id.empty? ? nil : owner_subject(@user_id)
    end

    def authorized? : Bool
      decode_code
      validate!
      verify_challenge!
      # Bound to a DPoP key (`dpop_jkt`, RFC 9449 section 10): redeemed only with a proof signed by it.
      raise Error.invalid_grant unless key_presented?(@code_jkt)
      resources
      redeem_code!
      true
    end

    private def decode_code
      decoded = Authly.jwt_decode(@code).first
      raise Error.invalid_grant unless decoded["client_id"]?.try(&.as_s?) == @client_id && decoded["token_type"]?.try(&.as_s?) == "authorization_code"
      @challenge = decoded["challenge"].as_s
      @method = decoded["method"].as_s
      @jti = decoded["jti"].as_s
      @exp = decoded["exp"]?
      @user_id = decoded["user_id"]?.try(&.as_s) || ""
      @code_resources = Resource.split(decoded["resource"]?.try(&.as_s?))
      @code_jkt = decoded["dpop_jkt"]?.try(&.as_s).presence
      code_redirect_uri = decoded["redirect_uri"].as_s

      # Validate redirect_uri matches the one in the code
      unless code_redirect_uri == @redirect_uri
        raise Error.invalid_redirect_uri
      end
    rescue e : Error
      # Re-raise Authly errors as-is
      raise e
    rescue
      # For other errors (JWT decode failures, etc), raise invalid_grant
      raise Error.invalid_grant
    end

    private def validate!
      raise Error.invalid_redirect_uri unless valid_redirect?
      raise Error.unauthorized_client unless client_authorized?
      raise Error.unauthorized_client unless grant_type_authorized?
    end

    private def verify_challenge!
      raise Error.invalid_grant if Authly.config.enforce_pkce? && challenge.empty?
      raise Error.invalid_grant if !challenge.empty? && Authly.config.enforce_pkce_s256? && method != "S256"
      return if challenge.empty?
      raise Error.unauthorized_client if verifier.empty?
      raise Error.unauthorized_client unless code_challenge.valid?(verifier)
    end

    # An authorization code is good for one redemption (RFC 6749 section 4.1.2); it is
    # consumed only once the request has passed every other check.
    private def redeem_code!
      raise Error.invalid_grant unless TokenStore.consume(Authly.config.token_store, @jti, @exp)
    end

    private def code_challenge
      CodeChallengeBuilder.build(challenge, method)
    end

    private def valid_redirect?
      Authly.clients.valid_redirect?(client_id, redirect_uri)
    end

    private def client_authorized?
      Authly.clients.authorized?(client_id, client_secret)
    end

    private def grant_type_authorized?
      Authly.clients.allowed_grant_type?(client_id, "authorization_code")
    end
  end
end
