require "random"

module Authly
  class ResponseType
    getter type : String,
      client_id : String,
      redirect_uri : String,
      scope : String = "",
      challenge : String = "",
      challenge_method : String = "",
      user_id : String = "",
      nonce : String = "",
      resource : String = "",
      dpop_jkt : String = ""

    def initialize(
      @type,
      @client_id,
      @redirect_uri,
      @scope,
      @challenge = "",
      @challenge_method = "",
      @user_id = "",
      @nonce = "",
      @resource = "",
      @dpop_jkt = "",
    )
    end

    def decode
      raise Error.invalid_redirect_uri if redirect_uri.empty?
      raise Error.unauthorized_client unless authorize_client(client_id, redirect_uri)
      raise Error.unauthorized_client unless grant_type_authorized?

      case @type
      when "code"  then code
      when "token" then token
      end
    end

    def code
      Code.new client_id, scope, redirect_uri, challenge, challenge_method, user_id, nonce, resource, dpop_jkt
    end

    def token
      AccessToken.new(client_id, scope)
    end

    private def authorize_client(client_id, redirect_uri)
      Authly.clients.valid_redirect?(client_id, redirect_uri)
    end

    private def grant_type_authorized?
      grant_type = @type == "code" ? "authorization_code" : "implicit"
      Authly.config.grant_types.includes?(grant_type) && Authly.clients.allowed_grant_type?(client_id, grant_type)
    end
  end
end
