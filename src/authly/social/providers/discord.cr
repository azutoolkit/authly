require "../provider"

module Authly
  module Social
    class Discord < Provider
      AUTHORIZE_URL = "https://discord.com/api/oauth2/authorize"
      TOKEN_URL     = "https://discord.com/api/oauth2/token"
      USERINFO_URL  = "https://discord.com/api/users/@me"
      TOKENINFO_URL = "https://discord.com/api/oauth2/@me"

      def initialize(
        client_id : String,
        client_secret : String,
        redirect_uri : String,
        scopes : Array(String) = ["identify", "email"],
        name : String = "discord",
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

      # Discord's authorization information names the application an access token was issued to.
      protected def access_token_issued_to_client?(access_token : String) : Bool
        info = fetch_userinfo_json(access_token, TOKENINFO_URL)
        info["application"]?.try(&.as_h?).try(&.["id"]?).try(&.as_s?) == @client_id
      rescue Error
        false
      end

      protected def build_profile(tokens : Tokens) : SocialProfile
        token = tokens.access_token
        raise Error.invalid_grant unless token

        claims = fetch_userinfo_json(token)
        uid = claims["id"]?.try(&.as_s?).presence
        raise Error.invalid_grant unless uid

        username = claims["username"]?.try(&.as_s?)
        global_name = claims["global_name"]?.try(&.as_s?).presence || username
        avatar_hash = claims["avatar"]?.try(&.as_s?).presence
        avatar_url = avatar_hash ? "https://cdn.discordapp.com/avatars/#{uid}/#{avatar_hash}.png" : nil

        SocialProfile.new(
          provider: @name,
          uid: uid,
          email: claims["email"]?.try(&.as_s?),
          email_verified: bool_claim(claims, "verified"),
          name: global_name,
          nickname: username,
          avatar_url: avatar_url,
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
