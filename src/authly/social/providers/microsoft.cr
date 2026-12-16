require "../provider"

module Authly
  module Social
    class Microsoft < Provider
      USERINFO_URL = "https://graph.microsoft.com/oidc/userinfo"

      getter tenant : String

      def initialize(
        client_id : String,
        client_secret : String,
        redirect_uri : String,
        @tenant : String = "common",
        scopes : Array(String) = ["openid", "profile", "email", "User.Read"],
        name : String = "microsoft",
      )
        super(name, client_id, client_secret, redirect_uri, scopes)
      end

      def authorize_endpoint : String
        "https://login.microsoftonline.com/#{@tenant}/oauth2/v2.0/authorize"
      end

      def token_endpoint : String
        "https://login.microsoftonline.com/#{@tenant}/oauth2/v2.0/token"
      end

      def userinfo_endpoint : String
        USERINFO_URL
      end

      def jwks_uri : String?
        "https://login.microsoftonline.com/#{@tenant}/discovery/v2.0/keys"
      end

      MULTI_TENANT = {"common", "organizations", "consumers"}
      TENANT_ID    = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i

      # The issuer names the tenant that signed the user in (`tid`). With a tenant id configured, only that
      # tenant is accepted; a multi-tenant endpoint or a tenant given by domain accepts the token's own.
      protected def valid_issuer?(claims : Hash(String, JSON::Any)) : Bool
        tid = claims["tid"]?.try(&.as_s?).presence
        return false unless tid && tid.matches?(TENANT_ID)
        return false if @tenant.matches?(TENANT_ID) && !@tenant.compare(tid, case_insensitive: true).zero?
        claims["iss"]?.try(&.as_s?) == "https://login.microsoftonline.com/#{tid}/v2.0"
      end

      protected def build_profile(tokens : Tokens) : SocialProfile
        claims = tokens.id_claims || begin
          token = tokens.access_token || raise Error.invalid_grant
          fetch_userinfo_json(token)
        end

        uid = (claims["sub"]?.try(&.as_s?) || claims["oid"]?.try(&.as_s?) || claims["id"]?.try(&.as_s?)).presence
        raise Error.invalid_grant unless uid

        email = (claims["email"]?.try(&.as_s?) || claims["preferred_username"]?.try(&.as_s?)).presence
        # Entra ID lets a tenant administrator put any address in `email`: it is verified only when the
        # token says so, never because it is present.
        verified = bool_claim(claims, "email_verified")

        SocialProfile.new(
          provider: @name,
          uid: uid,
          email: email,
          email_verified: verified,
          name: claims["name"]?.try(&.as_s?),
          first_name: claims["given_name"]?.try(&.as_s?),
          last_name: claims["family_name"]?.try(&.as_s?),
          avatar_url: claims["picture"]?.try(&.as_s?),
          access_token: tokens.access_token,
          id_token: tokens.id_token,
          refresh_token: tokens.refresh_token,
          expires_in: tokens.expires_in,
          raw_attributes: claims,
        )
      end
    end
  end
end
