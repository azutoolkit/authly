require "./spec_helper"

module ResourceSpec
  extend self

  API     = "https://api.example.com"
  FILES   = "https://files.example.com/v1"
  BILLING = "https://billing.example.com"

  # Client "1" (secret "secret") may ask for the API and the file store, not for billing.
  def allow : Nil
    Authly.config.resources["1"] = [API, FILES]
  end

  def client_token(resource = [] of String) : Authly::AccessToken
    Authly.access_token("client_credentials", client_id: "1", client_secret: "secret", scope: "read", resource: resource)
  end

  def aud(token : String) : JSON::Any?
    Authly.jwt_decode(token).first["aud"]?
  end

  def code(resource : String) : String
    Authly.code("code", "1", AuthorizationSecuritySpec::CALLBACK, "read", "", "", "alice", "", resource).to_s
  end

  def redeem(code : String, resource = [] of String) : Authly::AccessToken
    Authly.access_token("authorization_code", client_id: "1", client_secret: "secret",
      redirect_uri: AuthorizationSecuritySpec::CALLBACK, code: code, resource: resource)
  end

  def refresh(token : String, resource = [] of String) : Authly::AccessToken
    Authly.access_token("refresh_token", client_id: "1", client_secret: "secret", refresh_token: token, resource: resource)
  end

  def post_token(form : String) : {Int32, JSON::Any}
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    headers = HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}
    OAUTH_HANDLER.call(HTTP::Server::Context.new(HTTP::Request.new("POST", "/oauth/token", headers, form), response))
    response.close
    {response.status_code, JSON.parse(io.to_s.split("\r\n\r\n", 2).last)}
  end
end

describe Authly::Resource do
  it "takes absolute URIs with a host and no fragment" do
    Authly::Resource.valid?(ResourceSpec::API).should be_true
    Authly::Resource.valid?("https://api.example.com/v1?tenant=a").should be_true
    {"/v1", "api.example.com", "https://api.example.com/#part", "urn:example:api", ""}.each do |value|
      Authly::Resource.valid?(value).should be_false
    end
  end

  describe "at the token endpoint" do
    it "makes the resource the token's audience" do
      ResourceSpec.allow
      ResourceSpec.aud(ResourceSpec.client_token([ResourceSpec::API]).access_token).should eq ResourceSpec::API
    end

    it "makes several resources an audience array" do
      ResourceSpec.allow
      token = ResourceSpec.client_token([ResourceSpec::API, ResourceSpec::FILES, ResourceSpec::API]).access_token
      ResourceSpec.aud(token).should eq JSON.parse([ResourceSpec::API, ResourceSpec::FILES].to_json)
    end

    it "keeps the configured audience when no resource is asked for" do
      ResourceSpec.allow
      ResourceSpec.aud(ResourceSpec.client_token.access_token).should eq Authly.config.token_audience
    end

    it "refuses a resource the client may not ask for, or any when it has none" do
      expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_target]) { ResourceSpec.client_token([ResourceSpec::API]) }
      ResourceSpec.allow
      expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_target]) { ResourceSpec.client_token([ResourceSpec::BILLING]) }
    end

    it "refuses a resource that is not an absolute URI" do
      ResourceSpec.allow
      expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_target]) { ResourceSpec.client_token(["/v1"]) }
    end

    it "reads every resource parameter of the form and answers invalid_target" do
      ResourceSpec.allow
      base = "grant_type=client_credentials&client_id=1&client_secret=secret&scope=read"
      status, body = ResourceSpec.post_token("#{base}&resource=#{URI.encode_www_form(ResourceSpec::API)}&resource=#{URI.encode_www_form(ResourceSpec::FILES)}")
      status.should eq 200
      ResourceSpec.aud(body["access_token"].as_s).should eq JSON.parse([ResourceSpec::API, ResourceSpec::FILES].to_json)

      status, body = ResourceSpec.post_token("#{base}&resource=#{URI.encode_www_form(ResourceSpec::BILLING)}")
      status.should eq 400
      body["error"].should eq "invalid_target"
    end
  end

  describe "an authorization code" do
    it "gives a token for its resources, or a narrower one" do
      ResourceSpec.allow
      both = "#{ResourceSpec::API} #{ResourceSpec::FILES}"
      ResourceSpec.aud(ResourceSpec.redeem(ResourceSpec.code(both)).access_token).should eq JSON.parse([ResourceSpec::API, ResourceSpec::FILES].to_json)
      ResourceSpec.aud(ResourceSpec.redeem(ResourceSpec.code(both), [ResourceSpec::FILES]).access_token).should eq ResourceSpec::FILES
    end

    it "refuses a wider one without using the code up" do
      ResourceSpec.allow
      code = ResourceSpec.code(ResourceSpec::API)
      expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_target]) { ResourceSpec.redeem(code, [ResourceSpec::FILES]) }
      ResourceSpec.aud(ResourceSpec.redeem(code).access_token).should eq ResourceSpec::API
    end
  end

  describe "a refresh token" do
    it "remembers the resources of the grant: a refresh narrows, the next one may come back" do
      ResourceSpec.allow
      first = ResourceSpec.redeem(ResourceSpec.code("#{ResourceSpec::API} #{ResourceSpec::FILES}"))
      narrowed = ResourceSpec.refresh(first.refresh_token.not_nil!, [ResourceSpec::API])
      ResourceSpec.aud(narrowed.access_token).should eq ResourceSpec::API

      again = ResourceSpec.refresh(narrowed.refresh_token.not_nil!, [ResourceSpec::FILES])
      ResourceSpec.aud(again.access_token).should eq ResourceSpec::FILES
    end

    it "refuses a wider one without using the refresh token up" do
      ResourceSpec.allow
      first = ResourceSpec.redeem(ResourceSpec.code(ResourceSpec::API))
      expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_target]) do
        ResourceSpec.refresh(first.refresh_token.not_nil!, [ResourceSpec::FILES])
      end
      ResourceSpec.aud(ResourceSpec.refresh(first.refresh_token.not_nil!).access_token).should eq ResourceSpec::API
    end
  end

  it "works with token exchange" do
    ResourceSpec.allow
    Authly.config.resources["agent"] = [ResourceSpec::API]
    Authly.config.may_act = ->(_request : Authly::MayActRequest) { true }
    Authly.clients << Authly::Client.new("agent", "agent-secret", "https://agent.example.com/cb", "agent", "read", Authly::TokenExchange::GRANT_TYPE)
    person = Authly::AccessToken.new("1", "read", subject: "alice").access_token
    exchanged = Authly.access_token(Authly::TokenExchange::GRANT_TYPE, client_id: "agent", client_secret: "agent-secret",
      subject_token: person, subject_token_type: Authly::TokenExchange::ACCESS_TOKEN_TYPE, resource: [ResourceSpec::API])

    ResourceSpec.aud(exchanged.access_token).should eq ResourceSpec::API
  end

  it "is introspected as the audience of an opaque token" do
    ResourceSpec.allow
    Authly.config.token_strategy = :opaque
    Authly.config.token_store = Authly::InMemoryStore.new
    one = ResourceSpec.client_token([ResourceSpec::API]).access_token
    two = ResourceSpec.client_token([ResourceSpec::API, ResourceSpec::FILES]).access_token

    Authly.introspect(one)["aud"].should eq ResourceSpec::API
    Authly.introspect(two)["aud"].should eq JSON.parse([ResourceSpec::API, ResourceSpec::FILES].to_json)
  end

  describe "at the authorization endpoint" do
    it "puts every resource into the code" do
      ResourceSpec.allow
      query = "#{AuthorizationSecuritySpec.params}&resource=#{URI.encode_www_form(ResourceSpec::API)}&resource=#{URI.encode_www_form(ResourceSpec::FILES)}"
      consent = AuthorizationSecuritySpec.authorize(query, user: "alice")
      consent.status.should eq 200
      answer = AuthorizationSecuritySpec.decide({"consent_token" => consent.consent_token, "decision" => "approve"}, user: "alice")

      code = URI.parse(answer.location.not_nil!).query_params["code"]
      Authly.jwt_decode(code).first["resource"].should eq "#{ResourceSpec::API} #{ResourceSpec::FILES}"
    end

    it "redirects with invalid_target for a resource the client may not ask for" do
      ResourceSpec.allow
      query = "#{AuthorizationSecuritySpec.params}&resource=#{URI.encode_www_form(ResourceSpec::BILLING)}"
      answer = AuthorizationSecuritySpec.authorize(query, user: "alice")

      answer.status.should eq 302
      URI.parse(answer.location.not_nil!).query_params["error"].should eq "invalid_target"
    end
  end
end
