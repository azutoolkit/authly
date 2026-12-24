require "./spec_helper"
require "./dpop_spec"
require "./support/social_helpers"

# `dpop_jkt` (an authorization code bound to a DPoP key, RFC 9449 section 10) and server nonces (sections 8 and 9).
module DPoPBindingSpec
  extend self

  PAR_URL = "http://localhost:8080/oauth/par"

  class DownLimiter < Authly::InMemoryAttemptLimiter
    def increment(key : String, window : Time::Span) : Int32
      raise Authly::StoreUnavailable.new("redis://user:pw@host is down")
    end
  end

  record Answer, status : Int32, headers : HTTP::Headers, body : String do
    def json : JSON::Any
      JSON.parse(body)
    end

    def error : String?
      json["error"]?.try(&.as_s?)
    end

    def nonce : String
      headers["DPoP-Nonce"]
    end
  end

  def request(method : String, path : String, form : Hash(String, String)? = nil, proof : String? = nil, authorization : String? = nil,
              handler : HTTP::Handler | HTTP::Handler::HandlerProc = OAUTH_HANDLER) : Answer
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    headers = HTTP::Headers.new
    headers["Content-Type"] = "application/x-www-form-urlencoded" if form
    proof.try { |value| headers["DPoP"] = value }
    authorization.try { |value| headers["Authorization"] = value }
    context = HTTP::Server::Context.new(HTTP::Request.new(method, path, headers, form.try { |fields| HTTP::Params.encode(fields) }), response)
    handler.call(context)
    response.close
    Answer.new(response.status_code, response.headers, io.to_s.split("\r\n\r\n", 2).last)
  end

  def code(query : String) : String
    location = AuthorizationSecuritySpec.approve(query).location.not_nil!
    URI.parse(location).query_params["code"]
  end

  def bound_code(key : DPoPSpec::Key) : String
    code(AuthorizationSecuritySpec.params(dpop_jkt: key.jkt))
  end

  def redeem(code : String, proof : String? = nil) : Answer
    request("POST", "/oauth/token", {"grant_type" => "authorization_code", "client_id" => "1", "client_secret" => "secret",
                                     "redirect_uri" => AuthorizationSecuritySpec::CALLBACK, "code" => code}, proof)
  end

  def token_proof(key : DPoPSpec::Key, nonce : String? = nil) : String
    proof(key, "POST", DPoPSpec::TOKEN_URL, nonce)
  end

  def proof(key : DPoPSpec::Key, method : String, url : String, nonce : String? = nil, token : String? = nil, jti = Random::Secure.hex(12)) : String
    claims = {"jti" => jti, "htm" => method, "htu" => url, "iat" => Time.utc.to_unix} of String => String | Int64
    nonce.try { |value| claims["nonce"] = value }
    token.try { |value| claims["ath"] = Authly::DPoP.ath(value) }
    JWT.encode(claims, key.pem, JWT::Algorithm::ES256, typ: "dpop+jwt", jwk: key.jwk)
  end

  def push(proof : String? = nil, **extra) : Answer
    form = {"response_type" => "code", "client_id" => "1", "client_secret" => "secret", "redirect_uri" => AuthorizationSecuritySpec::CALLBACK,
            "scope" => "read", "state" => "st-1"}
    extra.each { |name, value| form[name.to_s] = value }
    request("POST", "/oauth/par", form, proof)
  end

  def pushed_code(answer : Answer) : String
    answer.status.should eq 201
    code("client_id=1&request_uri=#{URI.encode_www_form(answer.json["request_uri"].as_s)}")
  end

  def client_credentials(proof : String? = nil) : Answer
    request("POST", "/oauth/token", {"grant_type" => "client_credentials", "client_id" => "1", "client_secret" => "secret", "scope" => "read"}, proof)
  end

  def bearer : HTTP::Handler
    handler = Authly::Handler::Bearer.new(dpop_url: DPoPSpec::API_URL)
    handler.next = ->(context : HTTP::Server::Context) { context.response.print("{}") }
    handler
  end
end

describe "an authorization code bound to a DPoP key" do
  it "is redeemed by that key only, and a refused attempt does not use it up" do
    key = DPoPSpec::Key.new
    code = DPoPBindingSpec.bound_code(key)

    DPoPBindingSpec.redeem(code).error.should eq "invalid_grant"
    DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(DPoPSpec::Key.new)).error.should eq "invalid_grant"

    answer = DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key))
    answer.status.should eq 200
    DPoPSpec.claims(answer.json["access_token"].as_s)["cnf"]["jkt"].should eq key.jkt
    DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key)).error.should eq "invalid_grant"
  end

  it "stays bound with a dpop_jkt in the token request, which is not read" do
    code = DPoPBindingSpec.bound_code(DPoPSpec::Key.new)
    thief = DPoPSpec::Key.new
    form = {"grant_type" => "authorization_code", "client_id" => "1", "client_secret" => "secret", "code" => code,
            "redirect_uri" => AuthorizationSecuritySpec::CALLBACK, "dpop_jkt" => thief.jkt}
    DPoPBindingSpec.request("POST", "/oauth/token", form, DPoPBindingSpec.token_proof(thief)).error.should eq "invalid_grant"
  end

  it "takes any client without dpop_jkt, with a proof or without" do
    params = AuthorizationSecuritySpec.params
    DPoPBindingSpec.redeem(DPoPBindingSpec.code(params)).status.should eq 200
    DPoPBindingSpec.redeem(DPoPBindingSpec.code(params), DPoPBindingSpec.token_proof(DPoPSpec::Key.new)).status.should eq 200
    DPoPBindingSpec.redeem(DPoPBindingSpec.code(AuthorizationSecuritySpec.params(dpop_jkt: ""))).status.should eq 200
  end

  it "refuses a dpop_jkt that is not a SHA-256 thumbprint" do
    {"short", "#{"a" * 42}=", "#{"a" * 43}\n", "\xFF"}.each do |value|
      AuthorizationSecuritySpec.authorize(AuthorizationSecuritySpec.params(dpop_jkt: value), "user123").status.should eq 400
      DPoPBindingSpec.push(dpop_jkt: value).error.should eq "invalid_request"
    end
  end

  it "refuses a dpop_jkt given twice" do
    twice = "#{AuthorizationSecuritySpec.params(dpop_jkt: DPoPSpec::Key.new.jkt)}&dpop_jkt="
    AuthorizationSecuritySpec.authorize(twice, "user123").status.should eq 400
  end

  it "says nothing of an implicit token, which stays a bearer token" do
    Authly.config.grant_types += ["implicit"] unless Authly.config.grant_types.includes?("implicit")
    params = AuthorizationSecuritySpec.params(response_type: "token", dpop_jkt: DPoPSpec::Key.new.jkt)
    fragment = URI.parse(AuthorizationSecuritySpec.approve(params).location.not_nil!).fragment.not_nil!
    HTTP::Params.parse(fragment)["token_type"].should eq "Bearer"
  end

  it "is bound through social sign-in too" do
    http = SocialSpec::MockHttpClient.new
    SocialSpec.reset!(http)
    Authly.config.register_social_provider(Authly::Social::GitHub.new(client_id: "gh", client_secret: "s",
      redirect_uri: "http://localhost:8080/oauth/social/github/callback", scopes: ["read:user"]))
    Authly.config.social_owner_resolver = ->(profile : Authly::SocialProfile) : String? { "gh-#{profile.uid}" }
    http.post_responses[Authly::Social::GitHub::TOKEN_URL] = Authly::Social::HttpResponse.new(200, %({"access_token":"t"}))
    http.get_responses[Authly::Social::GitHub::USERINFO_URL] = Authly::Social::HttpResponse.new(200, %({"id":7,"login":"dev"}))
    key = DPoPSpec::Key.new
    start = ->(jkt : String) do
      SocialSpec.call(OAUTH_HANDLER, HTTP::Request.new("GET", "/oauth/social/github?#{AuthorizationSecuritySpec.params(dpop_jkt: jkt)}"))
    end

    start.call("short").status_code.should eq 400
    started = start.call(key.jkt)
    state = URI.parse(started.headers["Location"]).query_params["state"]
    callback = SocialSpec.call(OAUTH_HANDLER, HTTP::Request.new("GET",
      "/oauth/social/github/callback?code=c&state=#{URI.encode_www_form(state)}", headers: SocialSpec.cookies(started)))
    code = URI.parse(callback.headers["Location"]).query_params["code"]

    DPoPBindingSpec.redeem(code).error.should eq "invalid_grant"
    DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key)).status.should eq 200
  end

  describe "through a pushed request" do
    it "is bound by the parameter, by the proof, or by both" do
      key = DPoPSpec::Key.new
      proof = -> { DPoPBindingSpec.proof(key, "POST", DPoPBindingSpec::PAR_URL) }
      {DPoPBindingSpec.push(dpop_jkt: key.jkt), DPoPBindingSpec.push(proof.call), DPoPBindingSpec.push(proof.call, dpop_jkt: key.jkt)}.each do |answer|
        code = DPoPBindingSpec.pushed_code(answer)
        DPoPBindingSpec.redeem(code).error.should eq "invalid_grant"
        DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key)).status.should eq 200
      end
    end

    it "is refused when the parameter and the proof name different keys, or the proof is invalid" do
      key = DPoPSpec::Key.new
      proof = DPoPBindingSpec.proof(key, "POST", DPoPBindingSpec::PAR_URL)
      DPoPBindingSpec.push(proof, dpop_jkt: DPoPSpec::Key.new.jkt).error.should eq "invalid_request"
      DPoPBindingSpec.push(DPoPBindingSpec.token_proof(key)).error.should eq "invalid_dpop_proof"
    end

    it "does not tell the client why a store failed" do
      Authly.config.dpop_replay_limiter = DPoPBindingSpec::DownLimiter.new
      answer = DPoPBindingSpec.push(DPoPBindingSpec.proof(DPoPSpec::Key.new, "POST", DPoPBindingSpec::PAR_URL))
      answer.status.should eq 500
      answer.body.should_not contain "redis"
    end

    it "cannot be bound to another key by the authorization URL" do
      key = DPoPSpec::Key.new
      uri = DPoPBindingSpec.push(dpop_jkt: key.jkt).json["request_uri"].as_s
      code = DPoPBindingSpec.code("client_id=1&dpop_jkt=#{DPoPSpec::Key.new.jkt}&request_uri=#{URI.encode_www_form(uri)}")
      DPoPSpec.claims(code)["dpop_jkt"].should eq key.jkt
    end
  end
end

describe "DPoP nonces" do
  describe "Authly::DPoP.nonce_valid?" do
    it "takes a nonce until dpop_nonce_ttl has passed" do
      now = Time.utc
      Authly.config.dpop_nonce_ttl = 1.minute
      nonce = Authly::DPoP.nonce(now: now)
      Authly::DPoP.nonce_valid?(nonce, now: now + 59.seconds).should be_true
      Authly::DPoP.nonce_valid?(nonce, now: now + 60.seconds).should be_false
      Authly::DPoP.nonce_valid?(nonce, now: now - 30.seconds).should be_true
      Authly::DPoP.nonce_valid?(nonce, now: now - 31.seconds).should be_false
    end

    it "refuses a nonce it did not make" do
      nonce = Authly::DPoP.nonce
      seconds, _, mac = nonce.partition('.')
      {"", ".", "x", seconds, "#{seconds}.", "#{seconds.to_i64 + 1}.#{mac}", "#{nonce}x", ".#{mac}"}.each do |forged|
        Authly::DPoP.nonce_valid?(forged).should be_false
      end
    end

    it "takes the nonce of a node with the same secret only" do
      Authly.config.dpop_nonce_secret = "shared"
      nonce = Authly::DPoP.nonce
      Authly.config.secret_key = "another node's own"
      Authly::DPoP.nonce_valid?(nonce).should be_true
      Authly.config.dpop_nonce_secret = "other"
      Authly::DPoP.nonce_valid?(nonce).should be_false
    end
  end

  it "are signed with secret_key when dpop_nonce_secret is empty, never with an empty key" do
    Authly.config.dpop_nonce_secret = ""
    seconds = Time.utc.to_unix.to_s
    key = OpenSSL::HMAC.digest(:sha256, "", "authly-dpop-nonce")
    forged = "#{seconds}.#{DPoPSpec.b64(OpenSSL::HMAC.digest(:sha256, key, seconds))}"
    Authly::DPoP.nonce_valid?(forged).should be_false
    Authly::DPoP.nonce_valid?(Authly::DPoP.nonce).should be_true
  end

  it "do not replace require_dpop: a request without a proof is still refused" do
    Authly.config.require_dpop_nonce = true
    Authly.config.require_dpop = true
    DPoPBindingSpec.client_credentials.error.should eq "invalid_dpop_proof"
  end

  it "are neither asked for nor given out by default" do
    answer = DPoPBindingSpec.client_credentials(DPoPBindingSpec.token_proof(DPoPSpec::Key.new))
    answer.status.should eq 200
    answer.headers.has_key?("DPoP-Nonce").should be_false
  end

  it "are given out at the token endpoint and taken in the next proof" do
    Authly.config.require_dpop_nonce = true
    key = DPoPSpec::Key.new
    refused = DPoPBindingSpec.client_credentials(DPoPBindingSpec.token_proof(key))
    {refused.status, refused.error}.should eq({400, "use_dpop_nonce"})
    refused.headers["Cache-Control"].should eq "no-store"

    answer = DPoPBindingSpec.client_credentials(DPoPBindingSpec.token_proof(key, refused.nonce))
    answer.status.should eq 200
    Authly::DPoP.nonce_valid?(answer.nonce).should be_true
  end

  it "refuse an expired and a forged nonce" do
    Authly.config.require_dpop_nonce = true
    key = DPoPSpec::Key.new
    {Authly::DPoP.nonce(now: 6.minutes.ago), "#{Time.utc.to_unix}.forged"}.each do |nonce|
      DPoPBindingSpec.client_credentials(DPoPBindingSpec.token_proof(key, nonce)).error.should eq "use_dpop_nonce"
    end
  end

  it "do not count a proof refused for its nonce as used" do
    key = DPoPSpec::Key.new
    Authly.config.require_dpop_nonce = true
    DPoPBindingSpec.client_credentials(DPoPBindingSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, jti: "same")).error.should eq "use_dpop_nonce"
    DPoPBindingSpec.client_credentials(DPoPBindingSpec.proof(key, "POST", DPoPSpec::TOKEN_URL, Authly::DPoP.nonce, jti: "same")).status.should eq 200
  end

  it "leave a request without a proof alone" do
    Authly.config.require_dpop_nonce = true
    DPoPBindingSpec.client_credentials.json["token_type"].should eq "Bearer"
  end

  it "keep a code redeemable after the nonce was refused" do
    key = DPoPSpec::Key.new
    code = DPoPBindingSpec.bound_code(key)
    Authly.config.require_dpop_nonce = true
    refused = DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key))
    refused.error.should eq "use_dpop_nonce"
    DPoPBindingSpec.redeem(code, DPoPBindingSpec.token_proof(key, refused.nonce)).status.should eq 200
  end

  it "are asked for when a refresh token is redeemed" do
    key = DPoPSpec::Key.new
    tokens = DPoPBindingSpec.redeem(DPoPBindingSpec.bound_code(key), DPoPBindingSpec.token_proof(key)).json
    Authly.config.require_dpop_nonce = true
    form = {"grant_type" => "refresh_token", "client_id" => "1", "client_secret" => "secret", "refresh_token" => tokens["refresh_token"].as_s}
    refused = DPoPBindingSpec.request("POST", "/oauth/token", form, DPoPBindingSpec.token_proof(key))
    {refused.status, refused.error}.should eq({400, "use_dpop_nonce"})
    wrong = DPoPBindingSpec.proof(key, "GET", DPoPSpec::TOKEN_URL, refused.nonce)
    DPoPBindingSpec.request("POST", "/oauth/token", form, wrong).error.should eq "invalid_dpop_proof"
    DPoPBindingSpec.request("POST", "/oauth/token", form, DPoPBindingSpec.token_proof(key, refused.nonce)).status.should eq 200
  end

  it "are asked for at the pushed request endpoint" do
    Authly.config.require_dpop_nonce = true
    key = DPoPSpec::Key.new
    refused = DPoPBindingSpec.push(DPoPBindingSpec.proof(key, "POST", DPoPBindingSpec::PAR_URL))
    {refused.status, refused.error}.should eq({400, "use_dpop_nonce"})
    DPoPBindingSpec.push(DPoPBindingSpec.proof(key, "POST", DPoPBindingSpec::PAR_URL, refused.nonce)).status.should eq 201
  end

  it "are asked for by Handler::Bearer and the userinfo endpoint, with a DPoP challenge" do
    key = DPoPSpec::Key.new
    token = DPoPSpec.bound_token(key)
    Authly.config.require_dpop_nonce = true
    {
      { {"GET", "/orders"}, "#{DPoPSpec::API_URL}/orders", DPoPBindingSpec.bearer },
      { {"GET", "/oauth/userinfo"}, "http://localhost:8080/oauth/userinfo", OAUTH_HANDLER },
    }.each do |(method, path), url, handler|
      proof = DPoPBindingSpec.proof(key, method, url, token: token)
      refused = DPoPBindingSpec.request(method, path, proof: proof, authorization: "DPoP #{token}", handler: handler)
      {refused.status, refused.error}.should eq({401, "use_dpop_nonce"})
      refused.headers["WWW-Authenticate"].should eq %(DPoP realm="authly", error="use_dpop_nonce", algs="ES256 EdDSA")

      proof = DPoPBindingSpec.proof(key, method, url, refused.nonce, token)
      answer = DPoPBindingSpec.request(method, path, proof: proof, authorization: "DPoP #{token}", handler: handler)
      answer.status.should eq 200
      answer.headers.has_key?("DPoP-Nonce").should be_true
      answer.headers["Cache-Control"].should eq "no-store"

      wrong = DPoPBindingSpec.proof(key, "PUT", url, answer.nonce, token)
      refused = DPoPBindingSpec.request(method, path, proof: wrong, authorization: "DPoP #{token}", handler: handler)
      refused.headers["WWW-Authenticate"].should eq %(DPoP realm="authly", error="invalid_dpop_proof", algs="ES256 EdDSA")
    end
  end
end
