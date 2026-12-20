module Authly
  # Who wants to act for whom, as `Configuration#may_act` is asked: the subject of the token being exchanged, the
  # actor (the `sub` of the actor token, or the client itself), the client making the request and the scopes the new
  # token would carry.
  record MayActRequest, subject : String, actor : String, client_id : String, scopes : Array(String)

  # OAuth 2.0 Token Exchange (RFC 8693), for delegation: an agent (the client, or the holder of `actor_token`)
  # trades a person's access token (`subject_token`) for a token that says the agent acts for that person. The new
  # token's `sub` is the person and its `act` claim names the agent, with any earlier `act` nested inside, so a
  # resource server (Azu reads it as `Azu::Auth::Agent`) knows both.
  #
  # The exchange is refused unless:
  # - the client authenticates and is allowed the grant type;
  # - the subject token is an active access token (an actor token too, issued to this client);
  # - the subject token's `may_act` claim names the actor or the client (an app issues it as an
  #   `IssuanceOptions` claim, the actor's `sub`), or, when it has none,
  #   `Configuration#may_act` says yes (nobody may, while it is unset);
  # - the scope asked for is inside the subject token's.
  #
  # The new token lives at most `Configuration#token_exchange_ttl` and never past the subject token. It comes without
  # a refresh token or an ID token.
  class TokenExchange
    include GrantStrategy

    GRANT_TYPE        = "urn:ietf:params:oauth:grant-type:token-exchange"
    ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
    JWT_TOKEN_TYPE    = "urn:ietf:params:oauth:token-type:jwt"
    TOKEN_TYPES       = {ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE}
    # The most actors one token may name (the outer `act` and every one nested in it).
    MAX_ACTORS = 8

    getter client_id : String
    @subject_claims : Hash(String, JSON::Any)? = nil
    @actor : String? = nil
    @scope_granted : String? = nil
    @authenticated = false

    def initialize(@client_id : String, @client_secret : String, @subject_token : String, @subject_token_type : String,
                   @actor_token : String = "", @actor_token_type : String = "", @requested_token_type : String = "",
                   @scope : String = "")
    end

    def authorized? : Bool
      authenticate!
      raise Error.unauthorized_client unless may_act?
      raise Error.invalid_grant if actors.size > MAX_ACTORS
      granted_scope
      true
    end

    def subject : String?
      subject_claims["sub"]?.try(&.as_s?)
    end

    # The scope asked for (all of the subject token's when none is), which must be inside the subject token's.
    def granted_scope : String?
      @scope_granted ||= begin
        authenticate!
        held = scopes_of(subject_claims)
        asked = @scope.split(' ', remove_empty: true)
        raise Error.invalid_scope unless asked.all? { |scope| held.includes?(scope) }
        (asked.empty? ? held : asked).join(' ')
      end
    end

    def id_token? : Bool
      false
    end

    def issues_refresh? : Bool?
      false
    end

    def issued_token_type : String?
      ACCESS_TOKEN_TYPE
    end

    def not_after : Time?
      limit = Authly.config.token_exchange_ttl.from_now
      expires = subject_claims["exp"]?.try { |value| value.as_i64? || value.as_s?.try(&.to_i64?) }
      expires ? {limit, Time.unix(expires)}.min : limit
    end

    # `{"sub": actor, "client_id": client, "act": <the subject token's act>}`.
    def actor_claim : JSON::Any?
      claim = {"sub" => JSON::Any.new(actor), "client_id" => JSON::Any.new(client_id)}
      subject_claims["act"]?.try { |earlier| claim["act"] = earlier if earlier.as_h? }
      JSON::Any.new(claim)
    end

    private def authenticate! : Nil
      return if @authenticated
      raise Error.unauthorized_client unless Authly.clients.authorized?(client_id, @client_secret)
      raise Error.unauthorized_client unless Authly.clients.allowed_grant_type?(client_id, GRANT_TYPE)
      raise Error.invalid_request unless TOKEN_TYPES.includes?(@subject_token_type)
      raise Error.invalid_request unless @requested_token_type.empty? || @requested_token_type == ACCESS_TOKEN_TYPE
      @authenticated = true
    end

    private def subject_claims : Hash(String, JSON::Any)
      @subject_claims ||= begin
        raise Error.invalid_request if @subject_token.empty?
        claims = TokenManager.instance.active_claims(@subject_token) || raise Error.invalid_grant
        raise Error.invalid_grant unless claims["sub"]?.try(&.as_s?).presence
        claims
      end
    end

    # The actor token's subject when one was sent (it must be an active access token issued to this client),
    # otherwise the client itself.
    private def actor : String
      @actor ||= begin
        if @actor_token.empty?
          raise Error.invalid_request unless @actor_token_type.empty?
          client_id
        else
          raise Error.invalid_request unless TOKEN_TYPES.includes?(@actor_token_type)
          claims = TokenManager.instance.active_claims(@actor_token) || raise Error.invalid_grant
          raise Error.invalid_grant unless claims["cid"]?.try(&.as_s?) == client_id
          claims["sub"]?.try(&.as_s?).presence || raise Error.invalid_grant
        end
      end
    end

    # The actors the new token names: this one, then those of the subject token's `act`.
    private def actors : Array(String)
      list = [actor]
      current = subject_claims["act"]?.try(&.as_h?)
      while current && list.size <= MAX_ACTORS
        list << (current["sub"]?.try(&.as_s?) || "")
        current = current["act"]?.try(&.as_h?)
      end
      list
    end

    private def may_act? : Bool
      if allowed = subject_claims["may_act"]?
        entries = allowed.as_a? || [allowed]
        return entries.any? { |entry| names_actor?(entry) }
      end
      hook = Authly.config.may_act || return false
      hook.call(MayActRequest.new(subject.to_s, actor, client_id, granted_scope.to_s.split(' ', remove_empty: true)))
    end

    # An entry is the actor's `sub` as a string (an `IssuanceOptions` claim can only be a scalar), or an object with
    # `sub` and/or `client_id` (RFC 8693, section 4.4).
    private def names_actor?(entry : JSON::Any) : Bool
      entry.as_s?.try { |sub| return sub == actor }
      fields = entry.as_h? || return false
      sub = fields["sub"]?.try(&.as_s?)
      client = fields["client_id"]?.try(&.as_s?)
      return false if sub.nil? && client.nil?
      (sub.nil? || sub == actor) && (client.nil? || client == client_id)
    end

    private def scopes_of(claims : Hash(String, JSON::Any)) : Array(String)
      claims["scope"]?.try(&.as_s?).to_s.split(' ', remove_empty: true)
    end
  end
end
