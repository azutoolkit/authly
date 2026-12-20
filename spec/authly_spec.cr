require "./spec_helper"

describe Authly do
  client_id = "1"
  client_secret = "secret"
  state = "state"
  scope = "scope"
  redirect_uri = "https://www.example.com/callback"
  code_challenge = "code_challenge"
  code_challenge_method = "S256"

  describe ".access_token" do
    describe "openid" do
      it "gets id token" do
        openid_scope = "openid read"
        code = Authly::Code.new(
          client_id, openid_scope, redirect_uri, user_id: "username").to_s

        token = Authly.access_token(
          grant_type: "authorization_code",
          client_id: client_id,
          client_secret: client_secret,
          redirect_uri: redirect_uri,
          code: code)

        if id_token = token.id_token
          id_token_decoded = Authly.jwt_decode(id_token).first

          token.should be_a Authly::AccessToken
          id_token_decoded["user_id"].should eq "username"
        end
      end
    end

    it "returns access_token for AuthorizationCode grant" do
      verifier = "code_verifier"
      challenge = Digest::SHA256.base64digest(verifier)
      code = Authly.code("code", client_id, redirect_uri, "read", challenge, code_challenge_method).to_s
      token = Authly.access_token(
        grant_type: "authorization_code",
        client_id: client_id,
        client_secret: client_secret,
        redirect_uri: redirect_uri,
        code: code,
        verifier: verifier)

      token.should be_a Authly::AccessToken
    end

    it "returns access_token for ClientCredentials grant" do
      token = Authly.access_token(
        grant_type: "client_credentials",
        client_id: client_id,
        client_secret: client_secret)

      token.should be_a Authly::AccessToken
    end

    it "returns access_token for Password grant" do
      username = "username"
      password = "password"
      token = Authly.access_token(
        grant_type: "password",
        client_id: client_id,
        client_secret: client_secret,
        username: username,
        password: password)

      token.should be_a Authly::AccessToken
    end

    it "returns access_token for Refresh Token grant" do
      a_token = Authly::AccessToken.new(client_id, "read")
      token = Authly.access_token(
        grant_type: "refresh_token",
        client_id: client_id,
        client_secret: client_secret,
        refresh_token: a_token.refresh_token.not_nil!.to_s)

      token.should be_a Authly::AccessToken
    end
  end

  describe ".revoke" do
    it "revokes token" do
      a_token = Authly::AccessToken.new(client_id, scope).access_token
      Authly.revoke(a_token)
      Authly.revoked?(a_token).should be_true
    end

    it "does not revoke token" do
      a_token = Authly::AccessToken.new(client_id, scope).access_token
      Authly.revoked?(a_token).should be_false
    end

    it "raises error for invalid jwt token" do
      expect_raises JWT::DecodeError do
        Authly.revoked?("invalid_jti")
      end
    end
  end

  describe ".valid?" do
    it "returns true" do
      a_token = Authly::AccessToken.new(client_id, scope)
      token = a_token.access_token
      Authly.valid?(token).should be_true
    end

    it "returns false" do
      a_token = Authly::AccessToken.new(client_id, scope)
      token = a_token.access_token

      Authly.revoke(token)

      Authly.valid?(token).should be_false
    end

    it "returns false" do
      a_token = Authly::AccessToken.new(client_id, scope)
      token = a_token.access_token
      Authly.revoke(token)
      Authly.valid?(token).should be_false
    end
  end

  describe ".introspect" do
    it "returns active token" do
      a_token = Authly::AccessToken.new(client_id, scope)
      expected_token = Authly.jwt_decode(a_token.access_token).first
      token = Authly.introspect(a_token.access_token)

      token.should eq({
        "active" => true,
        "scope"  => scope,
        "cid"    => client_id,
        "exp"    => a_token.expires_at,
        "sub"    => expected_token["sub"],
        "aud"    => expected_token["aud"],
      })
    end

    it "returns inactive token" do
      token = Authly.introspect("invalid_token")

      token.should eq({"active" => false})
    end

    it "returns inactive token" do
      a_token = Authly::AccessToken.new(client_id, scope)
      token = Authly.introspect(a_token.to_s + "invalid")

      token.should eq({"active" => false})
    end
  end

  describe ".code" do
    it "returns an temporary code" do
      code = Authly.code("code", client_id, redirect_uri, scope)
      code.should be_a Authly::Code
    end

    it "raises invalid redirect uri" do
      expect_raises Authly::Error, Authly::ERROR_MSG[:invalid_redirect_uri] do
        Authly.code("code", client_id, "", scope, state)
      end
    end
  end
end
