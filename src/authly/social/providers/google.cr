require "../provider"

module Authly
  module Social
    class Google < Provider
      AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
      TOKEN_URL     = "https://oauth2.googleapis.com/token"
      USERINFO_URL  = "https://openidconnect.googleapis.com/v1/userinfo"
      JWKS_URL      = "https://www.googleapis.com/oauth2/v3/certs"
      TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
      ISSUERS       = ["https://accounts.google.com", "accounts.google.com"]

      def initialize(
        client_id : String,
        client_secret : String,
        redirect_uri : String,
        scopes : Array(String) = ["openid", "email", "profile"],
        name : String = "google",
      )
        super(name, client_id, client_secret, redirect_uri, scopes)
      end

      def authorize_endpoint : String
        AUTHORIZE_URL
      end

      def token_endpoint : String
        TOKEN_URL
      end

      def userinfo_endpoint : String
        USERINFO_URL
      end

      def jwks_uri : String?
        JWKS_URL
      end

      protected def id_token_issuers : Array(String)
        ISSUERS
      end

      # Google's tokeninfo names the client an access token was issued to.
      protected def access_token_issued_to_client?(access_token : String) : Bool
        response = http_client.get("#{TOKENINFO_URL}?#{URI::Params.encode({"access_token" => access_token})}")
        return false unless (200..299).includes?(response.status_code)
        info = parse_json_object(response.body)
        (info["aud"]?.try(&.as_s?) || info["azp"]?.try(&.as_s?)) == @client_id
      end

      protected def build_profile(tokens : Tokens) : SocialProfile
        claims = tokens.id_claims || begin
          token = tokens.access_token || raise Error.invalid_grant
          fetch_userinfo_json(token)
        end

        uid = claims["sub"]?.try(&.as_s?).presence || claims["id"]?.try(&.as_s?).presence
        raise Error.invalid_grant unless uid

        SocialProfile.new(
          provider: @name,
          uid: uid,
          email: claims["email"]?.try(&.as_s?),
          email_verified: bool_claim(claims, "email_verified"),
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
