require "../spec_helper"

module TokenExchangeSpec
  extend self

  GRANT = Authly::TokenExchange::GRANT_TYPE
  TYPE  = Authly::TokenExchange::ACCESS_TOKEN_TYPE

  # A client allowed to exchange tokens ("agent"), and one that is not ("1", from the suite's settings).
  def allow_agents(may_act : Bool? = true) : Nil
    Authly.clients << Authly::Client.new("agent", "agent-secret", "https://agent.example.com/callback", "agent", "read write", "client_credentials #{GRANT}")
    Authly.clients << Authly::Client.new("agent-2", "agent-secret", "https://agent2.example.com/callback", "agent-2", "read write", GRANT)
    Authly.config.may_act = ->(_request : Authly::MayActRequest) { may_act } unless may_act.nil?
  end

  # A person's access token, as an app issues it after sign-in.
  def person_token(scope = "read write", subject = "alice", options : Authly::IssuanceOptions? = nil) : String
    Authly::AccessToken.new("1", scope, subject: subject, options: options).access_token
  end

  def exchange(subject_token : String, client_id = "agent", scope = "", actor_token = "", actor_token_type = "",
               requested_token_type = "") : Authly::AccessToken
    Authly.access_token(GRANT, client_id: client_id, client_secret: "agent-secret", subject_token: subject_token,
      subject_token_type: TYPE, scope: scope, actor_token: actor_token, actor_token_type: actor_token_type,
      requested_token_type: requested_token_type)
  end

  def claims(token : String) : JSON::Any
    Authly.jwt_decode(token).first
  end
end

module Authly
  describe TokenExchange do
    it "issues a token for the person that names the agent acting for them" do
      TokenExchangeSpec.allow_agents
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token, scope: "read")

      claims = TokenExchangeSpec.claims(exchanged.access_token)
      claims["sub"].should eq "alice"
      claims["cid"].should eq "agent"
      claims["scope"].should eq "read"
      claims["act"].should eq JSON.parse(%({"sub":"agent","client_id":"agent"}))
      exchanged.issued_token_type.should eq TokenExchange::ACCESS_TOKEN_TYPE
      exchanged.refresh_token.should be_nil
      exchanged.id_token.should be_nil
      exchanged.expires_in.should be <= 15.minutes.total_seconds.to_i64
    end

    it "keeps the subject token's scope when none is asked for" do
      TokenExchangeSpec.allow_agents
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token("read"))

      TokenExchangeSpec.claims(exchanged.access_token)["scope"].should eq "read"
    end

    it "never outlives the subject token" do
      TokenExchangeSpec.allow_agents
      short = IssuanceOptions.new("api", 2.minutes.from_now)
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token(options: short))

      exchanged.expires_in.should be <= 2.minutes.total_seconds.to_i64
    end

    it "answers without a refresh token or an ID token, even for openid" do
      TokenExchangeSpec.allow_agents
      Authly.config.issue_refresh_tokens = true
      Authly.clients << Client.new("agent-oidc", "agent-secret", "https://oidc.example.com/callback", "agent-oidc", "read openid", TokenExchange::GRANT_TYPE)
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token("read openid"), client_id: "agent-oidc")

      exchanged.refresh_token.should be_nil
      exchanged.id_token.should be_nil
      JSON.parse(exchanged.to_json)["issued_token_type"].should eq TokenExchange::ACCESS_TOKEN_TYPE
    end

    it "nests the subject token's act, so the whole chain is kept" do
      TokenExchangeSpec.allow_agents
      first = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token)
      second = TokenExchangeSpec.exchange(first.access_token, client_id: "agent-2")

      act = TokenExchangeSpec.claims(second.access_token)["act"]
      act["sub"].should eq "agent-2"
      act["act"]["sub"].should eq "agent"
      TokenExchangeSpec.claims(second.access_token)["sub"].should eq "alice"
    end

    it "names the holder of the actor token as the actor" do
      TokenExchangeSpec.allow_agents
      actor = AccessToken.new("agent", "read", subject: "bot-7").access_token
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token, actor_token: actor, actor_token_type: TokenExchangeSpec::TYPE)

      TokenExchangeSpec.claims(exchanged.access_token)["act"].should eq JSON.parse(%({"sub":"bot-7","client_id":"agent"}))
    end

    it "asks the may_act hook who wants to act for whom" do
      TokenExchangeSpec.allow_agents(may_act: nil)
      asked = [] of MayActRequest
      Authly.config.may_act = ->(request : MayActRequest) { asked << request; true }
      TokenExchangeSpec.exchange(TokenExchangeSpec.person_token, scope: "read")

      asked.should eq [MayActRequest.new("alice", "agent", "agent", ["read"])]
    end

    it "lets the subject token's may_act claim name the actor, without the hook" do
      TokenExchangeSpec.allow_agents(may_act: nil)
      allowed = IssuanceOptions.new("api", 1.hour.from_now, {"may_act" => "agent"} of String => AdditionalClaim)
      subject = TokenExchangeSpec.person_token(options: allowed)

      TokenExchangeSpec.claims(TokenExchangeSpec.exchange(subject).access_token)["sub"].should eq "alice"
      expect_raises(Error, ERROR_MSG[:unauthorized_client]) { TokenExchangeSpec.exchange(subject, client_id: "agent-2") }
    end

    describe "refuses" do
      it "everybody while may_act is unset" do
        TokenExchangeSpec.allow_agents(may_act: nil)
        expect_raises(Error, ERROR_MSG[:unauthorized_client]) { TokenExchangeSpec.exchange(TokenExchangeSpec.person_token) }
      end

      it "an actor the hook says no to" do
        TokenExchangeSpec.allow_agents(may_act: false)
        expect_raises(Error, ERROR_MSG[:unauthorized_client]) { TokenExchangeSpec.exchange(TokenExchangeSpec.person_token) }
      end

      it "a client not allowed the grant type" do
        TokenExchangeSpec.allow_agents
        expect_raises(Error, ERROR_MSG[:unauthorized_client]) do
          Authly.access_token(TokenExchangeSpec::GRANT, client_id: "1", client_secret: "secret",
            subject_token: TokenExchangeSpec.person_token, subject_token_type: TokenExchangeSpec::TYPE)
        end
      end

      it "a client with the wrong secret" do
        TokenExchangeSpec.allow_agents
        expect_raises(Error, ERROR_MSG[:unauthorized_client]) do
          Authly.access_token(TokenExchangeSpec::GRANT, client_id: "agent", client_secret: "wrong",
            subject_token: TokenExchangeSpec.person_token, subject_token_type: TokenExchangeSpec::TYPE)
        end
      end

      it "a scope the subject token does not hold" do
        TokenExchangeSpec.allow_agents
        expect_raises(Error, ERROR_MSG[:invalid_scope]) do
          TokenExchangeSpec.exchange(TokenExchangeSpec.person_token("read"), scope: "read write")
        end
      end

      it "a subject token that is revoked, malformed or a refresh token" do
        TokenExchangeSpec.allow_agents
        revoked = TokenExchangeSpec.person_token
        Authly.revoke(revoked)
        refresh = AccessToken.new("1", "read", subject: "alice", refresh: true).refresh_token.not_nil!

        {revoked, "not-a-token", refresh}.each do |token|
          expect_raises(Error, ERROR_MSG[:invalid_grant]) { TokenExchangeSpec.exchange(token) }
        end
      end

      it "an actor token issued to another client" do
        TokenExchangeSpec.allow_agents
        actor = AccessToken.new("1", "read", subject: "bot-7").access_token
        expect_raises(Error, ERROR_MSG[:invalid_grant]) do
          TokenExchangeSpec.exchange(TokenExchangeSpec.person_token, actor_token: actor, actor_token_type: TokenExchangeSpec::TYPE)
        end
      end

      it "token types it does not know" do
        TokenExchangeSpec.allow_agents
        expect_raises(Error, ERROR_MSG[:invalid_request]) do
          Authly.access_token(TokenExchangeSpec::GRANT, client_id: "agent", client_secret: "agent-secret",
            subject_token: TokenExchangeSpec.person_token, subject_token_type: "urn:example:saml")
        end
        expect_raises(Error, ERROR_MSG[:invalid_request]) do
          TokenExchangeSpec.exchange(TokenExchangeSpec.person_token, requested_token_type: "urn:ietf:params:oauth:token-type:refresh_token")
        end
      end

      it "a chain longer than MAX_ACTORS" do
        TokenExchangeSpec.allow_agents
        token = TokenExchangeSpec.person_token
        TokenExchange::MAX_ACTORS.times { token = TokenExchangeSpec.exchange(token).access_token }
        expect_raises(Error, ERROR_MSG[:invalid_grant]) { TokenExchangeSpec.exchange(token) }
      end
    end

    it "is introspected with its act claim" do
      TokenExchangeSpec.allow_agents
      exchanged = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token)

      result = Authly.introspect(exchanged.access_token)
      result["sub"].should eq "alice"
      result["act"].should eq JSON.parse(%({"sub":"agent","client_id":"agent"}))
    end

    it "works with opaque tokens" do
      TokenExchangeSpec.allow_agents
      Authly.config.token_strategy = :opaque
      Authly.config.token_store = InMemoryStore.new
      first = TokenExchangeSpec.exchange(TokenExchangeSpec.person_token)
      second = TokenExchangeSpec.exchange(first.access_token, client_id: "agent-2")

      result = Authly.introspect(second.access_token)
      result["sub"].should eq "alice"
      result["act"].as(JSON::Any)["act"]["sub"].should eq "agent"
    end
  end
end

describe "token exchange at the token endpoint" do
  it "reads the RFC 8693 form fields and answers with issued_token_type" do
    TokenExchangeSpec.allow_agents
    form = {
      "grant_type"         => TokenExchangeSpec::GRANT,
      "client_id"          => "agent",
      "client_secret"      => "agent-secret",
      "subject_token"      => TokenExchangeSpec.person_token,
      "subject_token_type" => TokenExchangeSpec::TYPE,
      "scope"              => "read",
    }
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    headers = HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}
    OAUTH_HANDLER.call(HTTP::Server::Context.new(HTTP::Request.new("POST", "/oauth/token", headers, HTTP::Params.encode(form)), response))
    response.close

    response.status_code.should eq 200
    body = JSON.parse(io.to_s.split("\r\n\r\n", 2).last)
    body["issued_token_type"].should eq TokenExchangeSpec::TYPE
    body["refresh_token"]?.should be_nil
    TokenExchangeSpec.claims(body["access_token"].as_s)["act"]["sub"].should eq "agent"
  end
end
