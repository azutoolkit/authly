require "./spec_helper"
require "./support/social_helpers"

private APPLE_CLIENT = "com.example.app"

private def apple : Authly::Social::Apple
  Authly::Social::Apple.new(
    client_id: APPLE_CLIENT,
    client_secret: "apple-secret",
    redirect_uri: "https://example.com/oauth/social/apple/callback",
  )
end

private def google : Authly::Social::Google
  Authly::Social::Google.new(
    client_id: "goog-client",
    client_secret: "goog-secret",
    redirect_uri: "http://localhost:8080/oauth/social/google/callback",
  )
end

private def apple_claims(**extra)
  {
    "iss"            => "https://appleid.apple.com",
    "aud"            => APPLE_CLIENT,
    "sub"            => "apple-user-001",
    "email"          => "victim@example.com",
    "email_verified" => "true",
    "exp"            => (Time.utc + 10.minutes).to_unix,
  }.merge(extra.to_h.transform_keys(&.to_s))
end

private def setup : SocialSpec::MockHttpClient
  mock_http = SocialSpec::MockHttpClient.new
  SocialSpec.reset!(mock_http)
  mock_http.get_responses[Authly::Social::Apple::JWKS_URL] = SocialSpec::KEY.jwks
  mock_http
end

private def unsigned(claims) : String
  header = Base64.urlsafe_encode({alg: "none", typ: "JWT"}.to_json, padding: false)
  "#{header}.#{Base64.urlsafe_encode(claims.to_json, padding: false)}."
end

# Starts the redirect flow; returns the start response and the query the provider would receive.
private def start(handler, provider : String) : {HTTP::Client::Response, URI::Params}
  response = SocialSpec.call(handler, HTTP::Request.new("GET", "/oauth/social/#{provider}"))
  {response, URI::Params.parse(URI.parse(response.headers["Location"]).query || "")}
end

private def apple_callback(handler, state : String, id_token : String, headers = HTTP::Headers.new) : HTTP::Client::Response
  headers = headers.dup
  headers["Content-Type"] = "application/x-www-form-urlencoded"
  body = URI::Params.encode({"state" => state, "id_token" => id_token})
  SocialSpec.call(handler, HTTP::Request.new("POST", "/oauth/social/apple/callback", headers: headers, body: body))
end

describe "Social sign-in hardening" do
  describe "ID token verification" do
    it "accepts an ID token signed by the provider's published key" do
      setup
      profile = apple.verify_token(id_token: SocialSpec::KEY.sign(apple_claims))
      profile.uid.should eq("apple-user-001")
      profile.email_verified?.should be_true
    end

    it "refuses an ID token signed by another key" do
      setup
      forged = SocialSpec::SigningKey.new.sign(apple_claims, kid: SocialSpec::KEY.kid)
      expect_raises(Authly::Error) { apple.verify_token(id_token: forged) }
    end

    it "refuses an unsigned ID token" do
      setup
      expect_raises(Authly::Error) { apple.verify_token(id_token: unsigned(apple_claims)) }
    end

    it "refuses an HMAC token keyed with the provider's public key" do
      setup
      confused = JWT.encode(apple_claims, SocialSpec::KEY.jwk["n"], JWT::Algorithm::HS256, kid: SocialSpec::KEY.kid)
      expect_raises(Authly::Error) { apple.verify_token(id_token: confused) }
    end

    it "refuses a token for another client, from another issuer, or expired" do
      setup
      [
        apple_claims(aud: "another-app"),
        apple_claims(iss: "https://evil.example"),
        apple_claims(exp: (Time.utc - 1.minute).to_unix),
      ].each do |claims|
        expect_raises(Authly::Error) { apple.verify_token(id_token: SocialSpec::KEY.sign(claims)) }
      end
    end

    it "requires the nonce that was sent" do
      setup
      token = SocialSpec::KEY.sign(apple_claims(nonce: "expected"))
      apple.verify_token(id_token: token, nonce: "expected").uid.should eq("apple-user-001")
      expect_raises(Authly::Error) { apple.verify_token(id_token: token, nonce: "another") }
      expect_raises(Authly::Error) { apple.verify_token(id_token: SocialSpec::KEY.sign(apple_claims), nonce: "expected") }
    end

    it "refetches the keys once for an unknown kid, then not again before min_refresh" do
      mock_http = setup
      Authly.config.social_jwks_cache = Authly::Social::JwksCache.new(min_refresh: 0.seconds)
      apple.verify_token(id_token: SocialSpec::KEY.sign(apple_claims))
      fetched = mock_http.get_requests.size

      rotated = SocialSpec::SigningKey.new
      mock_http.get_responses[Authly::Social::Apple::JWKS_URL] = rotated.jwks
      apple.verify_token(id_token: rotated.sign(apple_claims)).uid.should eq("apple-user-001")
      mock_http.get_requests.size.should eq(fetched + 1)

      Authly.config.social_jwks_cache = Authly::Social::JwksCache.new
      apple.verify_token(id_token: rotated.sign(apple_claims))
      fetched = mock_http.get_requests.size
      3.times do
        expect_raises(Authly::Error) { apple.verify_token(id_token: rotated.sign(apple_claims, kid: "made-up")) }
      end
      mock_http.get_requests.size.should eq(fetched)
    end

    it "verifies a code exchange's ID token too" do
      mock_http = setup
      mock_http.post_responses[Authly::Social::Apple::TOKEN_URL] = Authly::Social::HttpResponse.new(
        200, {access_token: "a", id_token: unsigned(apple_claims)}.to_json
      )
      expect_raises(Authly::Error) { apple.exchange_code("code") }
    end
  end

  describe "Microsoft Entra ID" do
    tid = "11111111-2222-3333-4444-555555555555"
    claims = {
      "iss"   => "https://login.microsoftonline.com/#{tid}/v2.0",
      "aud"   => "ms-client",
      "sub"   => "ms-user",
      "tid"   => tid,
      "email" => "victim@example.com",
      "exp"   => (Time.utc + 10.minutes).to_unix,
    }

    it "refuses an unsigned ID token and never treats a bare email as verified" do
      mock_http = setup
      provider = Authly::Social::Microsoft.new("ms-client", "s", "https://example.com/cb")
      mock_http.get_responses[provider.jwks_uri.not_nil!] = SocialSpec::KEY.jwks

      expect_raises(Authly::Error) { provider.verify_token(id_token: unsigned(claims)) }
      provider.verify_token(id_token: SocialSpec::KEY.sign(claims)).email_verified?.should be_false
    end

    it "accepts only the configured tenant" do
      mock_http = setup
      own = Authly::Social::Microsoft.new("ms-client", "s", "https://example.com/cb", tenant: tid)
      other = Authly::Social::Microsoft.new("ms-client", "s", "https://example.com/cb", tenant: "99999999-2222-3333-4444-555555555555")
      [own, other].each { |provider| mock_http.get_responses[provider.jwks_uri.not_nil!] = SocialSpec::KEY.jwks }

      own.verify_token(id_token: SocialSpec::KEY.sign(claims)).uid.should eq("ms-user")
      expect_raises(Authly::Error) { other.verify_token(id_token: SocialSpec::KEY.sign(claims)) }
    end
  end

  describe "GenericOAuth2" do
    it "believes no ID token without a jwks_uri" do
      setup
      provider = Authly::Social::GenericOAuth2.new(
        "corp", "corp-client", "s", "https://example.com/cb",
        authorize_endpoint: "https://idp.example/authorize",
        token_endpoint: "https://idp.example/token",
        userinfo_endpoint: "https://idp.example/userinfo",
      )
      token = SocialSpec::KEY.sign({"iss" => "https://idp.example", "aud" => "corp-client", "sub" => "u", "exp" => (Time.utc + 1.minute).to_unix})
      expect_raises(Authly::Error) { provider.verify_token(id_token: token) }
    end

    it "discovers an OpenID Connect provider and verifies its ID tokens" do
      mock_http = setup
      issuer = "https://idp.example"
      mock_http.get_responses["#{issuer}/.well-known/openid-configuration"] = Authly::Social::HttpResponse.new(200, {
        issuer:                 issuer,
        authorization_endpoint: "#{issuer}/authorize",
        token_endpoint:         "#{issuer}/token",
        userinfo_endpoint:      "#{issuer}/userinfo",
        jwks_uri:               "#{issuer}/keys",
      }.to_json)
      mock_http.get_responses["#{issuer}/keys"] = SocialSpec::KEY.jwks

      provider = Authly::Social::GenericOAuth2.discover("corp", issuer, "corp-client", "s", "https://example.com/cb", http: mock_http)
      provider.authorize_endpoint.should eq("#{issuer}/authorize")

      claims = {"iss" => issuer, "aud" => "corp-client", "sub" => "u-1", "exp" => (Time.utc + 1.minute).to_unix}
      provider.verify_token(id_token: SocialSpec::KEY.sign(claims)).uid.should eq("u-1")
      expect_raises(Authly::Error) { provider.verify_token(id_token: unsigned(claims)) }
    end

    it "refuses a discovery document for another issuer" do
      mock_http = setup
      mock_http.get_responses["https://idp.example/.well-known/openid-configuration"] =
        Authly::Social::HttpResponse.new(200, {issuer: "https://evil.example"}.to_json)
      expect_raises(ArgumentError, /another issuer/) do
        Authly::Social::GenericOAuth2.discover("corp", "https://idp.example", "c", "s", "https://example.com/cb", http: mock_http)
      end
    end
  end

  describe "access tokens presented by a client" do
    it "refuses one from a provider that cannot say which client it was issued to" do
      mock_http = setup
      mock_http.get_responses[Authly::Social::GitHub::USERINFO_URL] = Authly::Social::HttpResponse.new(200, {id: 1}.to_json)
      github = Authly::Social::GitHub.new("gh", "s", "https://example.com/cb")
      expect_raises(Authly::Error) { github.verify_token(access_token: "token-from-another-app") }
    end

    it "refuses a Google access token issued to another client" do
      mock_http = setup
      mock_http.get_responses[Authly::Social::Google::USERINFO_URL] = Authly::Social::HttpResponse.new(200, {sub: "g-1"}.to_json)
      mock_http.get_responses["#{Authly::Social::Google::TOKENINFO_URL}?access_token=t"] =
        Authly::Social::HttpResponse.new(200, {aud: "another-client"}.to_json)
      expect_raises(Authly::Error) { google.verify_token(access_token: "t") }

      mock_http.get_responses["#{Authly::Social::Google::TOKENINFO_URL}?access_token=t"] =
        Authly::Social::HttpResponse.new(200, {aud: "goog-client"}.to_json)
      google.verify_token(access_token: "t").uid.should eq("g-1")
    end
  end

  describe "the redirect flow" do
    it "refuses a forged ID token posted to the callback" do
      setup
      Authly.config.register_social_provider(apple)
      Authly.owners << Authly::Owner.new(username: "victim", password: "x", id: "owner-victim", email: "victim@example.com")
      Authly.config.social_link_by_verified_email = true
      handler = Authly::Handler.new

      start_res, query = start(handler, "apple")
      response = apple_callback(handler, query["state"], unsigned(apple_claims(nonce: query["nonce"])), SocialSpec.cookies(start_res))
      response.status_code.should eq(400)
      JSON.parse(response.body)["error"].as_s.should eq("invalid_grant")
    end

    it "signs in with a genuine ID token carrying the flow's nonce" do
      setup
      Authly.config.register_social_provider(apple)
      Authly.owners << Authly::Owner.new(
        username: "apple-owner", password: "x", id: "owner-apple", social_identities: {"apple" => "apple-user-001"}
      )
      handler = Authly::Handler.new

      start_res, query = start(handler, "apple")
      stale = apple_callback(handler, query["state"], SocialSpec::KEY.sign(apple_claims(nonce: "replayed")), SocialSpec.cookies(start_res))
      stale.status_code.should eq(400)

      start_res, query = start(handler, "apple")
      response = apple_callback(handler, query["state"], SocialSpec::KEY.sign(apple_claims(nonce: query["nonce"])), SocialSpec.cookies(start_res))
      response.status_code.should eq(200)
      JSON.parse(response.body)["sub"].as_s.should eq("owner-apple")
    end

    it "ends only in the browser that started it, and leaves the flow usable there" do
      setup
      Authly.config.register_social_provider(apple)
      Authly.owners << Authly::Owner.new(
        username: "apple-owner-2", password: "x", id: "owner-apple-2", social_identities: {"apple" => "apple-user-001"}
      )
      handler = Authly::Handler.new
      start_res, query = start(handler, "apple")
      token = SocialSpec::KEY.sign(apple_claims(nonce: query["nonce"]))

      cookie = start_res.cookies["authly_social_apple"]
      cookie.http_only.should be_true
      cookie.secure.should be_true
      cookie.samesite.should eq(HTTP::Cookie::SameSite::None)

      elsewhere = apple_callback(handler, query["state"], token)
      elsewhere.status_code.should eq(400)
      JSON.parse(elsewhere.body)["error"].as_s.should eq("invalid_state")

      apple_callback(handler, query["state"], token, SocialSpec.cookies(start_res)).status_code.should eq(200)
    end

    it "can be told not to bind the browser" do
      setup
      Authly.config.social_bind_browser = false
      Authly.config.register_social_provider(apple)
      Authly.owners << Authly::Owner.new(
        username: "apple-owner-3", password: "x", id: "owner-apple-3", social_identities: {"apple" => "apple-user-001"}
      )
      handler = Authly::Handler.new
      start_res, query = start(handler, "apple")
      start_res.cookies["authly_social_apple"]?.should be_nil
      apple_callback(handler, query["state"], SocialSpec::KEY.sign(apple_claims(nonce: query["nonce"]))).status_code.should eq(200)
    end

    it "keeps the PKCE verifier out of the state" do
      mock_http = setup
      Authly.config.register_social_provider(google)
      Authly.config.social_owner_resolver = ->(profile : Authly::SocialProfile) : String? { profile.uid }
      mock_http.post_responses[Authly::Social::Google::TOKEN_URL] = Authly::Social::HttpResponse.new(200, {access_token: "a"}.to_json)
      mock_http.get_responses[Authly::Social::Google::USERINFO_URL] = Authly::Social::HttpResponse.new(200, {sub: "g-1"}.to_json)
      handler = Authly::Handler.new

      start_res, query = start(handler, "google")
      state = JSON.parse(Base64.decode_string(query["state"].partition('.')[0])).as_h
      state.has_key?("code_verifier").should be_false

      callback = HTTP::Request.new("GET", "/oauth/social/google/callback?code=c&state=#{URI.encode_www_form(query["state"])}", headers: SocialSpec.cookies(start_res))
      SocialSpec.call(handler, callback).status_code.should eq(200)

      verifier = mock_http.last_post_params["code_verifier"]
      state.values.map(&.as_s).should_not contain(verifier)
      Base64.urlsafe_encode(OpenSSL::Digest.new("SHA256").update(verifier).final, padding: false).should eq(query["code_challenge"])
    end
  end

  describe "linking by email" do
    profile = Authly::SocialProfile.new(provider: "google", uid: "new-uid", email: "linked@example.com", email_verified: true)

    it "is off unless configured" do
      Authly.owners << Authly::Owner.new(username: "linked", password: "x", id: "owner-linked", email: "linked@example.com")
      Authly.owners.resolve_social_owner(profile).should be_nil

      Authly.config.social_link_by_verified_email = true
      Authly.owners.resolve_social_owner(profile).should eq("owner-linked")
    end
  end
end
