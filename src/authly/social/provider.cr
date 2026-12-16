require "base64"
require "crypto/subtle"
require "json"
require "jwt"
require "uri"
require "./social_profile"
require "./http_client"
require "./jwks_cache"

module Authly
  module Social
    abstract class Provider
      getter name : String
      getter client_id : String
      getter client_secret : String
      getter redirect_uri : String
      getter scopes : Array(String)

      def initialize(
        @name : String,
        @client_id : String,
        @client_secret : String,
        @redirect_uri : String,
        @scopes : Array(String),
      )
      end

      abstract def authorize_endpoint : String
      abstract def token_endpoint : String
      abstract def userinfo_endpoint : String

      def authorize_url(
        state : String,
        code_challenge : String? = nil,
        code_challenge_method : String? = "S256",
        nonce : String? = nil,
        redirect_uri : String? = nil,
        scope : String? = nil,
        extra_params : Hash(String, String) = {} of String => String,
      ) : String
        uri = URI.parse(authorize_endpoint)
        effective_redirect = redirect_uri.presence || @redirect_uri
        effective_scope = scope.presence || @scopes.join(" ")

        params = URI::Params.build do |form|
          form.add("response_type", "code")
          form.add("client_id", @client_id)
          form.add("redirect_uri", effective_redirect) unless effective_redirect.empty?
          form.add("scope", effective_scope) unless effective_scope.empty?
          form.add("state", state)
          if challenge = code_challenge.presence
            form.add("code_challenge", challenge)
            form.add("code_challenge_method", code_challenge_method.presence || "S256")
          end
          if n = nonce.presence
            form.add("nonce", n)
          end
          default_authorize_params.each do |k, v|
            form.add(k, v) unless extra_params.has_key?(k)
          end
          extra_params.each do |k, v|
            form.add(k, v)
          end
        end

        uri.query = [uri.query.presence, params].compact.join("&")
        uri.to_s
      end

      # The provider's signing keys (its `jwks_uri`). nil: the provider issues no ID token this library can
      # verify, so an ID token from it is never believed.
      def jwks_uri : String?
        nil
      end

      # Whether the callback arrives as a cross-site POST (`response_mode=form_post`).
      def form_post_callback? : Bool
        false
      end

      # *nonce* is the value sent as `nonce` in `authorize_url`; an ID token in the answer must carry it.
      def exchange_code(
        code : String,
        redirect_uri : String? = nil,
        code_verifier : String? = nil,
        extra_params : Hash(String, String) = {} of String => String,
        nonce : String? = nil,
      ) : SocialProfile
        raise Error.invalid_request if code.empty?

        form = {
          "grant_type"    => "authorization_code",
          "code"          => code,
          "client_id"     => @client_id,
          "client_secret" => @client_secret,
          "redirect_uri"  => redirect_uri.presence || @redirect_uri,
        }
        if verifier = code_verifier.presence
          form["code_verifier"] = verifier
        end
        extra_params.each { |k, v| form[k] = v }

        headers = HTTP::Headers{"Accept" => "application/json"}
        response = http_client.post_form(token_endpoint, form, headers)
        raise Error.invalid_grant unless (200..299).includes?(response.status_code)

        token_data = parse_json_object(response.body)
        raise Error.invalid_grant if token_data.has_key?("error")

        id_token = token_data["id_token"]?.try(&.as_s?).presence
        build_profile(Tokens.new(
          access_token: token_data["access_token"]?.try(&.as_s?).presence,
          id_token: id_token,
          id_claims: id_token && jwks_uri ? verify_id_token!(id_token, nonce) : nil,
          refresh_token: token_data["refresh_token"]?.try(&.as_s?),
          expires_in: token_data["expires_in"]?.try(&.as_i64?),
          extra_params: extra_params,
        ))
      end

      # Signs a user in from a token the caller obtained from the provider itself (a native app's SDK).
      #
      # An ID token is verified against the provider's keys, and its `aud` must be this client. An access
      # token carries no audience, so it is accepted only from a provider that can be asked which client
      # it was issued to (`access_token_issued_to_client?`): otherwise a token the user gave to any other
      # application would sign that application's owner in here as the user.
      def verify_token(
        access_token : String? = nil,
        id_token : String? = nil,
        extra_params : Hash(String, String) = {} of String => String,
        nonce : String? = nil,
      ) : SocialProfile
        if jwt = id_token.presence
          build_profile(Tokens.new(id_token: jwt, id_claims: verify_id_token!(jwt, nonce), extra_params: extra_params))
        elsif token = access_token.presence
          raise Error.invalid_grant unless access_token_issued_to_client?(token)
          build_profile(Tokens.new(access_token: token, extra_params: extra_params))
        else
          raise Error.invalid_request
        end
      end

      # What the provider answered with. `id_claims` are the claims of `id_token` after its signature,
      # issuer, audience, expiry and nonce were checked; nil when there is no ID token or the provider
      # has no `jwks_uri`. A provider reads identity from `id_claims`, never from `id_token` itself.
      record Tokens,
        access_token : String? = nil,
        id_token : String? = nil,
        id_claims : Hash(String, JSON::Any)? = nil,
        refresh_token : String? = nil,
        expires_in : Int64? = nil,
        extra_params : Hash(String, String) = {} of String => String

      protected def default_authorize_params : Hash(String, String)
        {} of String => String
      end

      protected abstract def build_profile(tokens : Tokens) : SocialProfile

      # The `iss` values this provider's ID tokens carry.
      protected def id_token_issuers : Array(String)
        [] of String
      end

      protected def valid_issuer?(claims : Hash(String, JSON::Any)) : Bool
        id_token_issuers.includes?(claims["iss"]?.try(&.as_s?))
      end

      # Whether the provider confirms *access_token* was issued to this client. false (the default) refuses
      # access tokens in `verify_token`.
      protected def access_token_issued_to_client?(access_token : String) : Bool
        false
      end

      protected def fetch_userinfo_json(access_token : String, url : String = userinfo_endpoint) : Hash(String, JSON::Any)
        headers = HTTP::Headers{
          "Authorization" => "Bearer #{access_token}",
          "Accept"        => "application/json",
        }
        response = http_client.get(url, headers)
        raise Error.invalid_grant unless (200..299).includes?(response.status_code)
        parse_json_object(response.body)
      end

      protected def parse_json_object(body : String) : Hash(String, JSON::Any)
        JSON.parse(body).as_h
      rescue JSON::ParseException | TypeCastError
        raise Error.invalid_grant
      end

      ID_TOKEN_ALGORITHMS = {
        "RS256" => {JWT::Algorithm::RS256, "RSA"},
        "ES256" => {JWT::Algorithm::ES256, "EC"},
      }

      # The claims of *jwt* once its signature (against the provider's published keys), issuer, audience,
      # expiry and, when one was sent, nonce are verified. Anything else is `invalid_grant`.
      protected def verify_id_token!(jwt : String, nonce : String? = nil) : Hash(String, JSON::Any)
        uri = jwks_uri || raise Error.invalid_grant
        header = jwt_header(jwt)
        algorithm, key_type = ID_TOKEN_ALGORITHMS[header["alg"]?.try(&.as_s?)]? || raise Error.invalid_grant

        key = Authly.config.social_jwks_cache.key(uri, header["kid"]?.try(&.as_s?), http_client)
        raise Error.invalid_grant unless key && key.kty == key_type

        payload, _ = JWT.decode(jwt, key.to_pem, algorithm, verify: true, validate: false)
        claims = payload.as_h? || raise Error.invalid_grant
        verify_id_token_claims!(claims, nonce)
        claims
      rescue JWT::Error | OpenSSL::Error | ArgumentError | TypeCastError
        raise Error.invalid_grant
      end

      private def jwt_header(jwt : String) : Hash(String, JSON::Any)
        parts = jwt.split('.')
        raise Error.invalid_grant unless parts.size == 3
        parse_json_object(Base64.decode_string(parts[0]))
      rescue Base64::Error
        raise Error.invalid_grant
      end

      private def verify_id_token_claims!(claims : Hash(String, JSON::Any), nonce : String?) : Nil
        raise Error.invalid_grant unless valid_issuer?(claims)

        aud_claim = claims["aud"]?
        aud_matches =
          if s = aud_claim.try(&.as_s?)
            s == @client_id
          elsif arr = aud_claim.try(&.as_a?)
            arr.any? { |item| item.as_s? == @client_id }
          else
            false
          end
        raise Error.invalid_grant unless aud_matches

        exp = claims["exp"]?.try(&.as_i64?)
        raise Error.invalid_grant if exp.nil? || exp <= Time.utc.to_unix

        if expected = nonce.presence
          presented = claims["nonce"]?.try(&.as_s?) || ""
          raise Error.invalid_grant unless Crypto::Subtle.constant_time_compare(expected, presented)
        end
      end

      protected def bool_claim(claims : Hash(String, JSON::Any), key : String) : Bool
        val = claims[key]?
        return false unless val
        if !(b = val.as_bool?).nil?
          b
        elsif s = val.as_s?
          s.downcase == "true"
        else
          false
        end
      end

      protected def http_client : HttpClient
        Authly.config.social_http_client
      end
    end
  end
end
