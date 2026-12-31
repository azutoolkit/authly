require "./spec_helper"

private GRANT  = "urn:ietf:params:oauth:grant-type:device_code"
private TARGET = "https://ledger-production.example.com"
private OTHER  = "https://ledger-staging.example.com"

private def approve(data : Authly::DeviceCodeData, ends_at : Time? = nil, resources : Array(String)? = data.resources) : Nil
  data.verified = true
  data.user_id = "test_user"
  data.resources = resources
  data.token_expires_at = ends_at
  Authly.config.device_code_store.update(data.device_code, data)
end

private def redeem(data : Authly::DeviceCodeData, **args) : Authly::AccessToken
  Authly.access_token(GRANT, **args, client_id: "1", client_secret: "", device_code: data.device_code)
end

private def request_code(form : String, headers = HTTP::Headers.new) : {Int32, JSON::Any}
  io = IO::Memory.new
  response = HTTP::Server::Response.new(io)
  headers["Content-Type"] = "application/x-www-form-urlencoded"
  OAUTH_HANDLER.call(HTTP::Server::Context.new(HTTP::Request.new("POST", "/oauth/device/code", headers, form), response))
  response.close
  {response.status_code, JSON.parse(io.to_s.split("\r\n\r\n", 2).last)}
end

describe "What a device approval says about the token" do
  around_each do |example|
    before = Authly.config.resources["1"]?
    Authly.config.resources["1"] = [TARGET, OTHER]
    example.run
  ensure
    before ? (Authly.config.resources["1"] = before) : Authly.config.resources.delete("1")
  end

  it "makes the token end with the approval, for its resource, without a refresh token" do
    data = Authly::DeviceCode.create_device_authorization("1", "read", [TARGET])
    ends_at = 4.hours.from_now
    approve(data, ends_at)
    options = Authly::IssuanceOptions.new("https://auth.example.com", 5.minutes.from_now, {"gty" => "device"} of String => Authly::AdditionalClaim, issue_refresh: true)

    token = redeem(data, options: options)
    claims = Authly.jwt_decode(token.access_token).first
    claims["aud"].should eq TARGET
    claims["exp"].should eq ends_at.to_unix
    claims["gty"].should eq "device"
    token.refresh_token.should be_nil
  end

  it "leaves other approvals as they were" do
    data = Authly::DeviceCode.create_device_authorization("1", "read")
    approve(data)
    options = Authly::IssuanceOptions.new("https://auth.example.com", 5.minutes.from_now, issue_refresh: true)
    token = redeem(data, options: options)
    Authly.jwt_decode(token.access_token).first["aud"].should eq "https://auth.example.com"
    token.refresh_token.should_not be_nil
  end

  it "does not give a token for another resource, nor use up the code" do
    data = Authly::DeviceCode.create_device_authorization("1", "read", [OTHER])
    approve(data, 1.hour.from_now)
    expect_raises(Authly::Error, /target|resource/i) { redeem(data, resource: [TARGET]) }

    approve(data, 1.hour.from_now) # also lets the device ask again at once
    Authly.jwt_decode(redeem(data).access_token).first["aud"].should eq OTHER
  end

  it "gives nothing once the approval ended" do
    data = Authly::DeviceCode.create_device_authorization("1", "read", [TARGET])
    approve(data, 1.second.ago)
    expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_grant]) { redeem(data) }
  end

  it "redeems a code bound to a key only with that key" do
    data = Authly::DeviceCode.create_device_authorization("1", "read", [TARGET], "key-1")
    approve(data, 1.hour.from_now)
    expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_grant]) { redeem(data) }
    expect_raises(Authly::Error, Authly::ERROR_MSG[:invalid_grant]) { redeem(data, dpop_jkt: "key-2") }
    token = redeem(data, dpop_jkt: "key-1")
    token.token_type.should eq "DPoP"
    Authly.jwt_decode(token.access_token).first["cnf"]["jkt"].should eq "key-1"
  end

  it "keeps what the device asked for, and refuses a resource its client may not have" do
    status, answer = request_code("client_id=1&scope=read&resource=#{URI.encode_www_form(TARGET)}")
    status.should eq 200
    Authly.config.device_code_store.fetch(answer["device_code"].as_s).try(&.resources).should eq [TARGET]

    status, answer = request_code("client_id=1&scope=read&resource=#{URI.encode_www_form("https://billing.example.com")}")
    status.should eq 400
    answer["error"].should eq "invalid_target"
  end

  it "refuses a proof that does not check" do
    status, answer = request_code("client_id=1&scope=read", HTTP::Headers{"DPoP" => "nonsense"})
    status.should eq 400
    answer["error"].should eq "invalid_dpop_proof"
  end

  it "is introspected with the name of the person, when the host gives one" do
    data = Authly::DeviceCode.create_device_authorization("1", "read", [TARGET], "key-1")
    approve(data, 1.hour.from_now)
    token = redeem(data, dpop_jkt: "key-1").access_token
    Authly.introspect(token)["username"]?.should be_nil

    Authly.config.introspection_username = ->(subject : String) { "Ada (#{subject})".as(String?) }
    answer = Authly.introspect(token)
    answer["username"].should eq "Ada (test_user)"
    answer["aud"].should eq TARGET
  ensure
    Authly.config.introspection_username = nil
  end
end
