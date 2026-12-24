module Authly
  class Handler
    # An RFC 6750 error response: the status, the `WWW-Authenticate: Bearer` challenge and a JSON body. A DPoP
    # one (RFC 9449 section 7.1) says `DPoP` and the algorithms a proof may use instead.
    struct Challenge
      DESCRIPTIONS = {
        "invalid_request"    => "The request is malformed",
        "invalid_token"      => "The access token is invalid, expired or revoked",
        "insufficient_scope" => "The access token does not grant the required scope",
        "invalid_dpop_proof" => "The DPoP proof is missing, invalid or was used before",
        "use_dpop_nonce"     => "The DPoP proof must carry the nonce of the DPoP-Nonce header",
      }

      getter status : Int32
      getter error : String?
      getter scope : String?

      @algs : Array(String)? = nil

      def initialize(@realm : String, @status : Int32, @error : String? = nil, @scope : String? = nil)
      end

      # A request to a DPoP-protected resource whose proof failed a check; `algs` are the algorithms accepted.
      def self.invalid_dpop_proof(realm : String, algs : Array(String)) : Challenge
        dpop(realm, "invalid_dpop_proof", algs)
      end

      # A proof without a current nonce; the answer carries one in `DPoP-Nonce` (`DPoP.offer_nonce`).
      def self.use_dpop_nonce(realm : String, algs : Array(String)) : Challenge
        dpop(realm, "use_dpop_nonce", algs)
      end

      private def self.dpop(realm : String, error : String, algs : Array(String)) : Challenge
        challenge = new(realm, 401, error)
        challenge.algs = algs
        challenge
      end

      protected def algs=(@algs : Array(String)?)
      end

      def self.missing(realm : String) : Challenge
        new(realm, 401)
      end

      def self.invalid_request(realm : String) : Challenge
        new(realm, 400, "invalid_request")
      end

      def self.invalid_token(realm : String) : Challenge
        new(realm, 401, "invalid_token")
      end

      def self.insufficient_scope(realm : String, scope : String) : Challenge
        new(realm, 403, "insufficient_scope", scope)
      end

      def header : String
        String.build do |io|
          io << (@algs ? "DPoP" : "Bearer") << " realm=\"" << @realm << '"'
          @error.try { |error| io << ", error=\"" << error << '"' }
          @scope.try { |scope| io << ", scope=\"" << scope << '"' }
          @algs.try { |algs| io << ", algs=\"" << algs.join(' ') << '"' }
        end
      end

      def write(context : HTTP::Server::Context) : Nil
        context.response.headers["WWW-Authenticate"] = header
        context.response.headers["Cache-Control"] = "no-store"
        body = @error.try { |error| {error: error, error_description: DESCRIPTIONS[error]}.to_json } || "{}"
        ResponseHelper.write(context, @status, "application/json", body)
      end
    end

    # A CORS preflight is told apart by its headers only: anyone can send them, so what a handler lets
    # through on this ground is public. The next handler must answer `OPTIONS` without side effects.
    # :nodoc:
    def self.preflight?(request : HTTP::Request) : Bool
      request.method == "OPTIONS" && request.headers.has_key?("Access-Control-Request-Method")
    end

    # Header-safe: no quotes, backslashes, whitespace or control characters could split a challenge.
    # :nodoc:
    def self.header_token!(value : String, what : String) : String
      raise ArgumentError.new("Invalid #{what}: #{value.inspect}") unless value.matches?(/\A[\x21\x23-\x5B\x5D-\x7E]+\z/)
      value
    end
  end
end
