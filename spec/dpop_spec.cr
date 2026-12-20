require "./spec_helper"
require "ed25519"

module DPoPSpec
  extend self

  TOKEN_URL = "http://localhost:8080/oauth/token"
  API_URL   = "https://api.example.com"

  # A client's DPoP key: an EC P-256 key pair and its public JWK.
  class Key
    getter pem : String
    getter jwk : Hash(String, String)

    def initialize
      ec = OpenSSL::PKey::EC.generate(256)
      @pem = String.build { |io| ec.to_pem(io) }
      point = ec.public_key_bytes
      @jwk = {"kty" => "EC", "crv" => "P-256", "x" => DPoPSpec.b64(point[1, 32]), "y" => DPoPSpec.b64(point[33, 32])}
    end

    def jkt : String
      Authly::DPoP.thumbprint(jwk.transform_values { |value| JSON::Any.new(value) })
    end
  end

  def b64(bytes : Bytes) : String
    Base64.urlsafe_encode(bytes, padding: false)
  end

  def proof(key : Key, htm : String, htu : String, access_token : String? = nil, *, jti : String = Random::Secure.hex(12),
            iat : Int64 = Time.utc.to_unix, typ : String = "dpop+jwt", jwk = key.jwk) : String
    claims = {"jti" => jti, "htm" => htm, "htu" => htu, "iat" => iat} of String => String | Int64
    access_token.try { |token| claims["ath"] = Authly::DPoP.ath(token) }
    JWT.encode(claims, key.pem, JWT::Algorithm::ES256, typ: typ, jwk: jwk)
  end

  # POSTs `form` to the token endpoint, with `proof` as the DPoP header when given.
  def post(form : Hash(String, String), proof : String? = nil) : {Int32, JSON::Any}
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    headers = HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}
    proof.try { |value| headers["DPoP"] = value }
    request = HTTP::Request.new("POST", "/oauth/token", headers, HTTP::Params.encode(form))
    OAUTH_HANDLER.call(HTTP::Server::Context.new(request, response))
    response.close
    {response.status_code, JSON.parse(io.to_s.split("\r\n\r\n", 2).last)}
  end

  def client_credentials(proof : String? = nil) : {Int32, JSON::Any}
    post({"grant_type" => "client_credentials", "client_id" => "1", "client_secret" => "secret", "scope" => "read"}, proof)
  end

  def claims(token : String) : Hash(String, JSON::Any)
    Authly.jwt_decode(token).first.as_h
  end

  # A resource request through `Handler::Bearer` with DPoP on; answers the status and the challenge.
  def resource(authorization : String, proof : String? = nil, path = "/orders") : {Int32, String?}
    bearer = Authly::Handler::Bearer.new(dpop_url: API_URL)
    bearer.next = ->(context : HTTP::Server::Context) { context.response.print("ok") }
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    headers = HTTP::Headers{"Authorization" => authorization}
    proof.try { |value| headers["DPoP"] = value }
    context = HTTP::Server::Context.new(HTTP::Request.new("GET", path, headers), response)
    bearer.call(context)
    response.close
    {context.response.status_code, context.response.headers["WWW-Authenticate"]?}
  end

  def bound_token(key : Key) : String
    status, body = client_credentials(proof(key, "POST", TOKEN_URL))
    status.should eq 200
    body["access_token"].as_s
  end
end

describe Authly::DPoP do
  describe ".verify_proof" do
    it "answers the thumbprint of the key that signed the proof" do
      key = DPoPSpec::Key.new
      proof = Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL), "POST", DPoPSpec::TOKEN_URL)
      proof.jkt.should eq key.jkt
    end

    it "computes the RFC 7638 thumbprint" do
      jwk = {
        "kty" => JSON::Any.new("RSA"), "e" => JSON::Any.new("AQAB"), "alg" => JSON::Any.new("RS256"),
        "n" => JSON::Any.new("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"),
      }
      Authly::DPoP.thumbprint(jwk).should eq "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    end

    it "takes an EdDSA proof" do
      signing_key = Ed25519::SigningKey.new
      jwk = {"kty" => "OKP", "crv" => "Ed25519", "x" => DPoPSpec.b64(signing_key.verify_key.key_bytes)}
      claims = {"jti" => "ed-1", "htm" => "GET", "htu" => "https://api.example.com/x", "iat" => Time.utc.to_unix}
      proof = JWT.encode(claims, signing_key.key_bytes.hexstring, JWT::Algorithm::EdDSA, typ: "dpop+jwt", jwk: jwk)
      Authly::DPoP.verify_proof(proof, "GET", "https://api.example.com/x").jti.should eq "ed-1"
    end

    it "compares htu without query, fragment, case of the host or default port" do
      key = DPoPSpec::Key.new
      proof = DPoPSpec.proof(key, "GET", "https://API.example.com:443/orders?page=2")
      Authly::DPoP.verify_proof(proof, "GET", "https://api.example.com/orders").htm.should eq "GET"
    end

    it "refuses a proof used twice" do
      key = DPoPSpec::Key.new
      proof = DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL)
      Authly::DPoP.verify_proof(proof, "POST", DPoPSpec::TOKEN_URL)
      expect_raises(Authly::DPoP::InvalidProof, /used before/) do
        Authly::DPoP.verify_proof(proof, "POST", DPoPSpec::TOKEN_URL)
      end
    end

    it "refuses a proof for another method or URL" do
      key = DPoPSpec::Key.new
      expect_raises(Authly::DPoP::InvalidProof, /htm/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "GET", DPoPSpec::TOKEN_URL), "POST", DPoPSpec::TOKEN_URL)
      end
      expect_raises(Authly::DPoP::InvalidProof, /htu/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", "https://evil.example/oauth/token"), "POST", DPoPSpec::TOKEN_URL)
      end
    end

    it "refuses a proof too old or too far ahead" do
      key = DPoPSpec::Key.new
      {10.minutes.ago, 10.minutes.from_now}.each do |time|
        expect_raises(Authly::DPoP::InvalidProof, /too old or too new/) do
          Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, iat: time.to_unix), "POST", DPoPSpec::TOKEN_URL)
        end
      end
    end

    it "refuses another typ, a private key in the jwk, and a signature by another key" do
      key = DPoPSpec::Key.new
      expect_raises(Authly::DPoP::InvalidProof, /typ/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, typ: "JWT"), "POST", DPoPSpec::TOKEN_URL)
      end
      expect_raises(Authly::DPoP::InvalidProof, /private/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, jwk: key.jwk.merge({"d" => "secret"})), "POST", DPoPSpec::TOKEN_URL)
      end
      expect_raises(Authly::DPoP::InvalidProof, /signature/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, jwk: DPoPSpec::Key.new.jwk), "POST", DPoPSpec::TOKEN_URL)
      end
    end

    it "refuses an algorithm the configuration does not accept, and HMAC" do
      key = DPoPSpec::Key.new
      Authly.config.dpop_signing_algorithms = %w[EdDSA]
      expect_raises(Authly::DPoP::InvalidProof, /alg/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL), "POST", DPoPSpec::TOKEN_URL)
      end
      Authly.config.dpop_signing_algorithms = %w[HS256]
      hmac = JWT.encode({"jti" => "h", "htm" => "POST", "htu" => DPoPSpec::TOKEN_URL, "iat" => Time.utc.to_unix}, "k", JWT::Algorithm::HS256, typ: "dpop+jwt", jwk: {"kty" => "oct", "k" => "aw"})
      expect_raises(Authly::DPoP::InvalidProof) { Authly::DPoP.verify_proof(hmac, "POST", DPoPSpec::TOKEN_URL) }
    end

    it "needs the hash of the access token when one is given" do
      key = DPoPSpec::Key.new
      url = "https://api.example.com/orders"
      expect_raises(Authly::DPoP::InvalidProof, /ath/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "GET", url), "GET", url, "the-token")
      end
      expect_raises(Authly::DPoP::InvalidProof, /ath/) do
        Authly::DPoP.verify_proof(DPoPSpec.proof(key, "GET", url, "another-token"), "GET", url, "the-token")
      end
      Authly::DPoP.verify_proof(DPoPSpec.proof(key, "GET", url, "the-token"), "GET", url, "the-token").ath.should eq Authly::DPoP.ath("the-token")
    end
  end

  describe "at the token endpoint" do
    it "binds the token to the key and calls it a DPoP token" do
      key = DPoPSpec::Key.new
      status, body = DPoPSpec.client_credentials(DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL))
      status.should eq 200
      body["token_type"].should eq "DPoP"
      DPoPSpec.claims(body["access_token"].as_s)["cnf"]["jkt"].should eq key.jkt
    end

    it "issues a bearer token without a proof" do
      status, body = DPoPSpec.client_credentials
      status.should eq 200
      body["token_type"].should eq "Bearer"
      DPoPSpec.claims(body["access_token"].as_s)["cnf"]?.should be_nil
    end

    it "refuses an invalid proof, and a request without one when DPoP is required" do
      key = DPoPSpec::Key.new
      status, body = DPoPSpec.client_credentials(DPoPSpec.proof(key, "GET", DPoPSpec::TOKEN_URL))
      {status, body["error"]}.should eq({400, "invalid_dpop_proof"})

      Authly.config.require_dpop = true
      status, body = DPoPSpec.client_credentials
      {status, body["error"]}.should eq({400, "invalid_dpop_proof"})
    end

    it "binds the refresh token, which only a proof by the same key redeems" do
      key = DPoPSpec::Key.new
      status, body = DPoPSpec.post({"grant_type" => "password", "client_id" => "1", "client_secret" => "secret",
                                    "username" => "username", "password" => "password", "scope" => "read"},
        DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL))
      status.should eq 200
      refresh = body["refresh_token"].as_s
      DPoPSpec.claims(refresh)["jkt"].should eq key.jkt
      form = {"grant_type" => "refresh_token", "client_id" => "1", "client_secret" => "secret", "refresh_token" => refresh}

      DPoPSpec.post(form).first.should eq 400
      DPoPSpec.post(form, DPoPSpec.proof(DPoPSpec::Key.new, "POST", DPoPSpec::TOKEN_URL)).first.should eq 400

      status, body = DPoPSpec.post(form, DPoPSpec.proof(key, "POST", DPoPSpec::TOKEN_URL))
      status.should eq 200
      body["token_type"].should eq "DPoP"
      DPoPSpec.claims(body["access_token"].as_s)["cnf"]["jkt"].should eq key.jkt
    end

    it "is announced in the discovery document" do
      io = IO::Memory.new
      response = HTTP::Server::Response.new(io)
      OAUTH_HANDLER.call(HTTP::Server::Context.new(HTTP::Request.new("GET", "/.well-known/openid-configuration"), response))
      response.close
      JSON.parse(io.to_s.split("\r\n\r\n", 2).last)["dpop_signing_alg_values_supported"].should eq JSON.parse(%(["ES256","EdDSA"]))
    end
  end

  describe "introspection" do
    it "returns the binding and the token type" do
      key = DPoPSpec::Key.new
      answer = Authly.introspect(DPoPSpec.bound_token(key))
      answer["cnf"].as(JSON::Any)["jkt"].should eq key.jkt
      answer["token_type"].should eq "DPoP"
    end

    it "keeps the binding of an opaque token" do
      Authly.config.token_strategy = :opaque
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      Authly::DPoP.bound_key(Authly::TokenManager.instance.active_claims(token).not_nil!).should eq key.jkt
    end
  end

  describe ".verify_resource_request" do
    it "takes a proof by the token's key with the token's hash" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      url = "#{DPoPSpec::API_URL}/orders"
      request = HTTP::Request.new("GET", "/orders", HTTP::Headers{"DPoP" => DPoPSpec.proof(key, "GET", url, token)})
      Authly::DPoP.verify_resource_request(request, token, DPoPSpec.claims(token), url).jkt.should eq key.jkt
    end

    it "refuses a bearer token, a missing proof, two proofs, and another key" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      url = "#{DPoPSpec::API_URL}/orders"
      unbound = DPoPSpec.client_credentials.last["access_token"].as_s
      {
        {unbound, HTTP::Headers{"DPoP" => DPoPSpec.proof(key, "GET", url, unbound)}, /not bound/},
        {token, HTTP::Headers.new, /no proof/},
        {token, HTTP::Headers{"DPoP" => [DPoPSpec.proof(key, "GET", url, token), DPoPSpec.proof(key, "GET", url, token)]}, /more than one/},
        {token, HTTP::Headers{"DPoP" => DPoPSpec.proof(DPoPSpec::Key.new, "GET", url, token)}, /another key/},
      }.each do |presented, headers, reason|
        expect_raises(Authly::DPoP::InvalidProof, reason) do
          Authly::DPoP.verify_resource_request(HTTP::Request.new("GET", "/orders", headers), presented, DPoPSpec.claims(presented), url)
        end
      end
    end
  end

  describe "at the userinfo endpoint" do
    it "takes a DPoP token only with the DPoP scheme and a proof" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      url = "http://localhost:8080/oauth/userinfo"
      userinfo = ->(authorization : String, proof : String?) do
        io = IO::Memory.new
        response = HTTP::Server::Response.new(io)
        headers = HTTP::Headers{"Authorization" => authorization}
        proof.try { |value| headers["DPoP"] = value }
        context = HTTP::Server::Context.new(HTTP::Request.new("GET", "/oauth/userinfo", headers), response)
        OAUTH_HANDLER.call(context)
        response.close
        {context.response.status_code, JSON.parse(io.to_s.split("\r\n\r\n", 2).last)["error"]?}
      end

      userinfo.call("Bearer #{token}", nil).should eq({401, "invalid_token"})
      userinfo.call("DPoP #{token}", nil).should eq({401, "invalid_dpop_proof"})
      userinfo.call("DPoP #{token}", DPoPSpec.proof(key, "GET", url, token)).first.should eq 200
    end
  end

  describe "in Handler::Bearer" do
    it "takes a DPoP token with its proof" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      DPoPSpec.resource("DPoP #{token}", DPoPSpec.proof(key, "GET", "#{DPoPSpec::API_URL}/orders", token)).first.should eq 200
    end

    it "refuses a DPoP token without a valid proof, with a DPoP challenge" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      status, challenge = DPoPSpec.resource("DPoP #{token}", DPoPSpec.proof(key, "GET", "#{DPoPSpec::API_URL}/other", token))
      status.should eq 401
      challenge.should eq %(DPoP realm="authly", error="invalid_dpop_proof", algs="ES256 EdDSA")
    end

    it "refuses a DPoP token presented as a bearer token, and a bearer token presented as DPoP" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      DPoPSpec.resource("Bearer #{token}").should eq({401, %(Bearer realm="authly", error="invalid_token")})

      unbound = DPoPSpec.client_credentials.last["access_token"].as_s
      proof = DPoPSpec.proof(key, "GET", "#{DPoPSpec::API_URL}/orders", unbound)
      DPoPSpec.resource("DPoP #{unbound}", proof).first.should eq 401
      DPoPSpec.resource("Bearer #{unbound}").first.should eq 200
    end

    it "knows no DPoP scheme without dpop_url" do
      key = DPoPSpec::Key.new
      token = DPoPSpec.bound_token(key)
      bearer = Authly::Handler::Bearer.new
      io = IO::Memory.new
      response = HTTP::Server::Response.new(io)
      headers = HTTP::Headers{"Authorization" => "DPoP #{token}", "DPoP" => DPoPSpec.proof(key, "GET", "#{DPoPSpec::API_URL}/orders", token)}
      context = HTTP::Server::Context.new(HTTP::Request.new("GET", "/orders", headers), response)
      bearer.call(context)
      context.response.status_code.should eq 401
      context.response.headers["WWW-Authenticate"].should eq %(Bearer realm="authly")
    end
  end
end
