require "openssl"

# What the social sign-in specs share: a provider HTTP double, a signing key pair with its published
# key set, and the cookie a browser would carry from the start of the flow to the callback.
module SocialSpec
  class MockHttpClient
    include Authly::Social::HttpClient

    property post_responses = Hash(String, Authly::Social::HttpResponse).new
    property get_responses = Hash(String, Authly::Social::HttpResponse).new
    property last_post_params = Hash(String, String).new
    getter get_requests = [] of String

    def post_form(
      url : String,
      params : Hash(String, String),
      headers : HTTP::Headers = HTTP::Headers.new,
    ) : Authly::Social::HttpResponse
      @last_post_params = params
      @post_responses[url]? || Authly::Social::HttpResponse.new(404, %({"error":"not_found"}))
    end

    def get(
      url : String,
      headers : HTTP::Headers = HTTP::Headers.new,
    ) : Authly::Social::HttpResponse
      @get_requests << url
      @get_responses[url]? || Authly::Social::HttpResponse.new(404, %({"error":"not_found"}))
    end
  end

  # An RSA key pair standing in for a provider's signing key.
  class SigningKey
    getter private_pem : String
    getter jwk : Hash(String, String)

    def initialize
      key = OpenSSL::PKey::RSA.new(2048)
      @private_pem = key.to_pem
      @jwk = Authly::JWKS::PublicKey.parse(key.public_key.to_pem).to_jwk("RS256")
    end

    def kid : String
      @jwk["kid"]
    end

    def jwks : Authly::Social::HttpResponse
      Authly::Social::HttpResponse.new(200, {keys: [@jwk]}.to_json)
    end

    def sign(claims, kid : String? = self.kid) : String
      JWT.encode(claims, @private_pem, JWT::Algorithm::RS256, kid: kid)
    end
  end

  KEY = SigningKey.new

  def self.reset!(mock_http : MockHttpClient) : Nil
    Authly.config.social_providers.clear
    Authly.config.social_owner_resolver = nil
    Authly.config.on_social_authenticated = nil
    Authly.config.social_http_client = mock_http
    Authly.config.social_jwks_cache = Authly::Social::JwksCache.new
    Authly.config.state_store = Authly::InMemoryStateStore.new
  end

  # The `Cookie` header a browser sends after *response* set its cookies.
  def self.cookies(response : HTTP::Client::Response) : HTTP::Headers
    pairs = response.cookies.map { |cookie| "#{cookie.name}=#{cookie.value}" }
    pairs.empty? ? HTTP::Headers.new : HTTP::Headers{"Cookie" => pairs.join("; ")}
  end

  def self.call(handler : HTTP::Handler, request : HTTP::Request) : HTTP::Client::Response
    io = IO::Memory.new
    context = HTTP::Server::Context.new(request, HTTP::Server::Response.new(io))
    handler.call(context)
    context.response.close
    io.rewind
    HTTP::Client::Response.from_io(io)
  end
end
