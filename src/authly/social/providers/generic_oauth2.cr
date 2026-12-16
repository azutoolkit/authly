require "../provider"

module Authly
  module Social
    class GenericOAuth2 < Provider
      getter authorize_endpoint : String
      getter token_endpoint : String
      getter userinfo_endpoint : String
      getter uid_field : String
      getter email_field : String
      getter email_verified_field : String
      getter name_field : String
      getter avatar_field : String
      getter jwks_uri : String?
      getter issuer : String?

      def initialize(
        name : String,
        client_id : String,
        client_secret : String,
        redirect_uri : String,
        @authorize_endpoint : String,
        @token_endpoint : String,
        @userinfo_endpoint : String,
        scopes : Array(String) = ["openid", "profile", "email"],
        @uid_field : String = "sub",
        @email_field : String = "email",
        @email_verified_field : String = "email_verified",
        @name_field : String = "name",
        @avatar_field : String = "picture",
        @jwks_uri : String? = nil,
        @issuer : String? = nil,
      )
        raise ArgumentError.new("#{name}: jwks_uri needs the issuer its ID tokens carry") if @jwks_uri && @issuer.nil?
        super(name, client_id, client_secret, redirect_uri, scopes)
      end

      # An OpenID Connect provider from its discovery document (`<issuer>/.well-known/openid-configuration`):
      # the endpoints and `jwks_uri` come from the document, so its ID tokens are verified.
      def self.discover(
        name : String,
        issuer : String,
        client_id : String,
        client_secret : String,
        redirect_uri : String,
        scopes : Array(String) = ["openid", "profile", "email"],
        http : HttpClient = Authly.config.social_http_client,
      ) : GenericOAuth2
        response = http.get("#{issuer.rchop('/')}/.well-known/openid-configuration", HTTP::Headers{"Accept" => "application/json"})
        raise ArgumentError.new("#{name}: no discovery document at #{issuer}") unless (200..299).includes?(response.status_code)
        document = JSON.parse(response.body).as_h
        raise ArgumentError.new("#{name}: the discovery document is for another issuer") unless document["issuer"]?.try(&.as_s?) == issuer

        new(
          name: name,
          client_id: client_id,
          client_secret: client_secret,
          redirect_uri: redirect_uri,
          authorize_endpoint: document["authorization_endpoint"].as_s,
          token_endpoint: document["token_endpoint"].as_s,
          userinfo_endpoint: document["userinfo_endpoint"]?.try(&.as_s?) || "",
          scopes: scopes,
          jwks_uri: document["jwks_uri"].as_s,
          issuer: issuer,
        )
      rescue ex : JSON::ParseException | TypeCastError | KeyError
        raise ArgumentError.new("#{name}: unreadable discovery document at #{issuer} (#{ex.class})")
      end

      protected def id_token_issuers : Array(String)
        [@issuer].compact
      end

      protected def build_profile(tokens : Tokens) : SocialProfile
        claims = tokens.id_claims || begin
          token = tokens.access_token || raise Error.invalid_grant
          fetch_userinfo_json(token)
        end

        raw_uid = claims[@uid_field]? || claims["sub"]? || claims["id"]?
        uid = (raw_uid.try(&.as_s?) || raw_uid.try(&.as_i64?).try(&.to_s)).presence
        raise Error.invalid_grant unless uid

        SocialProfile.new(
          provider: @name,
          uid: uid,
          email: claims[@email_field]?.try(&.as_s?),
          email_verified: bool_claim(claims, @email_verified_field),
          name: claims[@name_field]?.try(&.as_s?),
          first_name: claims["given_name"]?.try(&.as_s?),
          last_name: claims["family_name"]?.try(&.as_s?),
          nickname: claims["nickname"]?.try(&.as_s?) || claims["preferred_username"]?.try(&.as_s?),
          avatar_url: claims[@avatar_field]?.try(&.as_s?),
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
