module Authly
  module GrantStrategy
    abstract def authorized? : Bool

    @requested_resources = [] of String
    @granted_resources : Array(String)? = nil
    @presented_jkt : String? = nil

    # The thumbprint of the key the token request's DPoP proof was signed with (RFC 9449), nil without a proof. Set
    # by `Grant` before `authorized?`: a grant bound to a key (a DPoP refresh token) needs a proof by that key.
    def presented_jkt=(@presented_jkt : String?)
    end

    # Whether the request may redeem a grant bound to the key `bound`: always for one bound to none, else only with a
    # proof signed by that key.
    private def key_presented?(bound : String?) : Bool
      return true unless bound
      presented = @presented_jkt
      !presented.nil? && Crypto::Subtle.constant_time_compare(presented, bound)
    end

    # The `resource` parameters of the token request (RFC 8707), set by `Grant` before `authorized?`.
    def requested_resources=(@requested_resources : Array(String))
    end

    # The resources the grant was bound to before this request (the authorization code's, the refresh token's),
    # nil when it was bound to none: a request may narrow them, never widen them.
    def bound_resources : Array(String)?
      nil
    end

    # The resources the token is for, checked (`invalid_target`) the first time it is asked. A grant that uses
    # something up (a code, a refresh token) asks before it does, so a refused resource costs the client nothing.
    def resources : Array(String)
      @granted_resources ||= Resource.grant(client_id, @requested_resources, bound_resources)
    end

    # Who the issued token is about, when the grant identifies someone it can trust:
    # the client for the client credentials grant, the resource owner for grants that
    # authenticated one. Nil leaves the token with an anonymous subject.
    def subject : String?
      nil
    end

    # The scope the strategy resolved itself (the refresh token grant); nil when the grant
    # does not know it and `Grant` reads it from the authorization code.
    def granted_scope : String?
      nil
    end

    # The name the owner store knows the subject by, when it is not the subject itself (the device code grant:
    # the owner who approved the device). `Grant` asks the owner store for the ID token claims with it.
    def id_token_owner : String?
      subject
    end

    # The scope a refresh token issued by this grant keeps granting, when it differs from the access token's.
    def refresh_scope : String?
      nil
    end

    # The rotation family of the refresh token this grant redeemed, nil when it redeemed none.
    def refresh_family : String?
      nil
    end

    # When the family of the refresh token this grant redeemed stops being renewable; nil when it redeemed none
    # (a new family then gets a fresh deadline).
    def refresh_family_expires_at : Time?
      nil
    end

    # Whether the token may come with an ID token (a token exchange issues none: nobody signed in).
    def id_token? : Bool
      true
    end

    # Whether to issue a refresh token, when the grant decides it (nil: the configuration does).
    def issues_refresh? : Bool?
      nil
    end

    # The issuance options for the token, from the ones the configuration gave (the device code grant: an approval
    # with an end sets them).
    def issuance_options(options : IssuanceOptions?) : IssuanceOptions?
      options
    end

    # The `issued_token_type` of the answer (RFC 8693), nil for grants that do not exchange tokens.
    def issued_token_type : String?
      nil
    end

    # The latest the token may expire, when the grant limits it (a token exchange: never past the subject token).
    def not_after : Time?
      nil
    end

    # The token's `act` claim (RFC 8693), when the grant issues one.
    def actor_claim : JSON::Any?
      nil
    end

    # The identifier an owner carries in its ID token, which is what the `sub` of its access
    # tokens must match; the username when the owner store cannot say.
    private def owner_subject(username : String) : String
      Authly.owners.id_token(username)["sub"].to_s
    rescue
      username
    end
  end

  class GrantFactory
    def self.create(grant_type : String, **args) : GrantStrategy
      raise Error.unsupported_grant_type unless Authly.config.grant_types.includes?(grant_type)
      case grant_type
      when "authorization_code"
        AuthorizationCode.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          redirect_uri: args.fetch(:redirect_uri, "").to_s,
          code: args.fetch(:code, "").to_s,
          verifier: args.fetch(:verifier, "").to_s
        )
      when "client_credentials"
        ClientCredentials.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          scope: args.fetch(:scope, "").to_s
        )
      when "password"
        Password.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          username: args.fetch(:username, "").to_s,
          password: args.fetch(:password, "").to_s
        )
      when "refresh_token"
        RefreshToken.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          refresh_token: args.fetch(:refresh_token, "").to_s,
          requested_scope: args.fetch(:scope, nil).try(&.to_s)
        )
      when "urn:ietf:params:oauth:grant-type:device_code"
        DeviceCode.new(
          client_id: args.fetch(:client_id, "").to_s,
          device_code: args.fetch(:device_code, "").to_s
        )
      when "challenge_response", "urn:ietf:params:oauth:grant-type:challenge"
        ChallengeResponse.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          challenge_id: args.fetch(:challenge_id, "").to_s,
          response: args.fetch(:response, "").to_s,
          scope: args.fetch(:scope, "").to_s,
          key_id: args[:key_id]?.try(&.to_s),
          algorithm: args[:algorithm]?.try(&.to_s),
          grant_type: grant_type,
        )
      when "social", "urn:ietf:params:oauth:grant-type:social"
        SocialGrant.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          provider_name: args.fetch(:provider, "").to_s,
          code: args.fetch(:code, "").to_s,
          redirect_uri: args.fetch(:redirect_uri, "").to_s,
          verifier: args.fetch(:verifier, "").to_s,
          subject_token: args.fetch(:subject_token, "").to_s,
          id_token: args.fetch(:id_token, "").to_s,
          scope: args.fetch(:scope, "").to_s,
          grant_type: grant_type,
        )
      when TokenExchange::GRANT_TYPE
        TokenExchange.new(
          client_id: args.fetch(:client_id, "").to_s,
          client_secret: args.fetch(:client_secret, "").to_s,
          subject_token: args.fetch(:subject_token, "").to_s,
          subject_token_type: args.fetch(:subject_token_type, "").to_s,
          actor_token: args.fetch(:actor_token, "").to_s,
          actor_token_type: args.fetch(:actor_token_type, "").to_s,
          requested_token_type: args.fetch(:requested_token_type, "").to_s,
          scope: args.fetch(:scope, "").to_s,
        )
      else
        raise Error.unsupported_grant_type
      end
    end
  end

  class Grant
    @grant_strategy : GrantStrategy
    property code : String
    @client_id : String
    @cert_thumbprint : String?
    @dpop_jkt : String?
    @options : IssuanceOptions?

    def initialize(grant_type : String, **args)
      @options = args[:options]?
      @grant_strategy = GrantFactory.create(grant_type, **args)
      @client_id = args.fetch(:client_id, "").to_s
      @code = args.fetch(:code, "").to_s
      @cert_thumbprint = args[:cert_thumbprint]?.try(&.to_s)
      @dpop_jkt = args[:dpop_jkt]?.try(&.to_s)
      @grant_strategy.presented_jkt = @dpop_jkt
      @grant_strategy.requested_resources = Resource.parse(resource_values(args[:resource]?))
    end

    private def resource_values(value) : Array(String)
      case value
      when Array  then value.map(&.to_s)
      when String then [value]
      else             [] of String
      end
    end

    def token : AccessToken
      validate_scope!
      authorized?

      access_token
    end

    def authorized?
      @grant_strategy.authorized?
    end

    private def access_token
      strategy = @grant_strategy
      AccessToken.new(
        strategy.client_id, scope, generate_id_token, @cert_thumbprint, strategy.subject,
        strategy.refresh_family, strategy.refresh_scope, strategy.refresh_family_expires_at, options: strategy.issuance_options(@options),
        act: strategy.actor_claim, not_after: strategy.not_after, refresh: strategy.issues_refresh?,
        issued_token_type: strategy.issued_token_type, resources: strategy.resources,
        refresh_resources: strategy.bound_resources || strategy.resources, dpop_jkt: @dpop_jkt)
    end

    private def generate_id_token
      return unless @grant_strategy.id_token?
      return unless scope.split.includes?("openid")

      if !@code.empty? && @grant_strategy.is_a?(AuthorizationCode)
        user_id = auth_code["user_id"].as_s
        payload = Authly.owners.id_token(user_id)
        payload["nonce"] = auth_code["nonce"].as_s unless auth_code["nonce"]?.try(&.as_s?).to_s.empty?
        payload["iss"] = Authly.config.issuer
        payload["aud"] = @client_id
        Authly.jwt_encode(payload)
      elsif sub = @grant_strategy.subject
        payload =
          begin
            Authly.owners.id_token(@grant_strategy.id_token_owner || sub)
          rescue
            {
              "user_id" => sub,
              "sub"     => sub,
              "iat"     => Time.utc.to_unix,
              "exp"     => Authly.config.access_ttl.from_now.to_unix,
              "iss"     => Authly.config.issuer,
            } of String => String | Int64
          end
        payload["iss"] = Authly.config.issuer
        payload["aud"] = @client_id
        Authly.jwt_encode(payload)
      end
    end

    private def auth_code
      Authly.jwt_decode(@code).first
    end

    private def scope : String
      @grant_strategy.granted_scope || code_scope
    end

    private def code_scope : String
      return "" if @code.empty?
      auth_code["scope"].as_s
    end

    private def validate_scope!
      return if scope.empty?
      unless Authly.clients.allowed_scopes?(@client_id, scope)
        raise Error.invalid_scope
      end
    end
  end
end
