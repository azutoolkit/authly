require "jwt"
require "jwt/jwks"
require "./http_client"

module Authly
  module Social
    # The signing keys of the upstream providers, by `jwks_uri`.
    #
    # A key set is kept for `ttl`. A `kid` that is not in the kept set triggers one refetch (providers
    # rotate keys), but not more often than every `min_refresh`: a caller presenting made-up `kid`s
    # cannot make this process hammer the provider.
    class JwksCache
      private record Entry, keys : Array(JWT::JWKS::JWK), fetched_at : Time::Instant

      def initialize(@ttl : Time::Span = 1.hour, @min_refresh : Time::Span = 1.minute)
        @entries = {} of String => Entry
        @mutex = Mutex.new
      end

      # The key *kid* names in the set at *jwks_uri*, or the set's only key when the token names none.
      def key(jwks_uri : String, kid : String?, http : HttpClient) : JWT::JWKS::JWK?
        @mutex.synchronize do
          entry = @entries[jwks_uri]?
          entry = refresh(jwks_uri, http) if entry.nil? || age(entry) >= @ttl
          found = pick(entry.keys, kid)
          if found.nil? && age(entry) >= @min_refresh
            found = pick(refresh(jwks_uri, http).keys, kid)
          end
          found
        end
      end

      def clear : Nil
        @mutex.synchronize { @entries.clear }
      end

      private def age(entry : Entry) : Time::Span
        Time.instant - entry.fetched_at
      end

      private def pick(keys : Array(JWT::JWKS::JWK), kid : String?) : JWT::JWKS::JWK?
        signing = keys.select { |key| key.use.nil? || key.use == "sig" }
        if wanted = kid.presence
          signing.find { |key| key.kid == wanted }
        elsif signing.size == 1
          signing.first
        end
      end

      # An unreachable or unreadable key set is remembered as empty, so it is asked for again only
      # after `min_refresh`.
      private def refresh(jwks_uri : String, http : HttpClient) : Entry
        @entries[jwks_uri] = Entry.new(fetch(jwks_uri, http), Time.instant)
      end

      private def fetch(jwks_uri : String, http : HttpClient) : Array(JWT::JWKS::JWK)
        response = http.get(jwks_uri, HTTP::Headers{"Accept" => "application/json"})
        return [] of JWT::JWKS::JWK unless (200..299).includes?(response.status_code)
        JWT::JWKS::JWKSet.from_json(response.body).keys
      rescue JSON::ParseException | JSON::SerializableError | Error
        [] of JWT::JWKS::JWK
      end
    end
  end
end
