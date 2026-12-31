require "./spec_helper"

module Authly
  describe InMemoryStore do
    describe "#store" do
      it "stores token payload by token_id" do
        store = InMemoryStore.new
        payload = {"cid" => "client_1", "scope" => "read"} of String => (String | Int64 | Bool | Float64)

        store.store("token_123", payload)
        fetched = store.fetch("token_123")
        fetched["cid"].should eq "client_1"
        fetched["scope"].should eq "read"
      end

      it "stores multiple tokens independently" do
        store = InMemoryStore.new
        payload1 = {"cid" => "client_1"} of String => (String | Int64 | Bool | Float64)
        payload2 = {"cid" => "client_2"} of String => (String | Int64 | Bool | Float64)

        store.store("token_1", payload1)
        store.store("token_2", payload2)

        store.fetch("token_1")["cid"].should eq "client_1"
        store.fetch("token_2")["cid"].should eq "client_2"
      end

      it "overwrites existing token with same token_id" do
        store = InMemoryStore.new
        payload1 = {"cid" => "client_1"} of String => (String | Int64 | Bool | Float64)
        payload2 = {"cid" => "client_2"} of String => (String | Int64 | Bool | Float64)

        store.store("token_1", payload1)
        store.store("token_1", payload2)

        store.fetch("token_1")["cid"].should eq "client_2"
      end

      it "stores different data types in payload" do
        store = InMemoryStore.new
        payload = {
          "string_val" => "test",
          "int_val"    => 123_i64,
          "bool_val"   => true,
          "float_val"  => 3.14,
        } of String => (String | Int64 | Bool | Float64)

        store.store("token_1", payload)
        fetched = store.fetch("token_1")

        fetched["string_val"].should eq "test"
        fetched["int_val"].should eq 123_i64
        fetched["bool_val"].should be_true
        fetched["float_val"].should eq 3.14
      end
    end

    describe "#fetch" do
      it "fetches stored token payload" do
        store = InMemoryStore.new
        payload = {"cid" => "client_1", "scope" => "read"} of String => (String | Int64 | Bool | Float64)
        store.store("token_1", payload)

        result = store.fetch("token_1")
        result.should eq payload
      end

      it "raises Error for non-existent token" do
        store = InMemoryStore.new

        expect_raises(Error, "The token is invalid or expired") do
          store.fetch("non_existent_token")
        end
      end
    end

    describe "#revoke" do
      it "marks token as revoked" do
        store = InMemoryStore.new

        store.revoke("token_1")
        store.revoked?("token_1").should be_true
      end

      it "allows revoking multiple tokens" do
        store = InMemoryStore.new

        store.revoke("token_1")
        store.revoke("token_2")

        store.revoked?("token_1").should be_true
        store.revoked?("token_2").should be_true
      end

      it "revocation is idempotent" do
        store = InMemoryStore.new

        store.revoke("token_1")
        store.revoke("token_1") # Revoke again

        store.revoked?("token_1").should be_true
      end

      it "revokes token without requiring it to be stored first" do
        store = InMemoryStore.new

        store.revoke("token_never_stored")
        store.revoked?("token_never_stored").should be_true
      end
    end

    describe "#revoked?" do
      it "returns true for revoked token" do
        store = InMemoryStore.new
        store.revoke("token_1")

        store.revoked?("token_1").should be_true
      end

      it "returns false for non-revoked token" do
        store = InMemoryStore.new
        payload = {"cid" => "client_1"} of String => (String | Int64 | Bool | Float64)
        store.store("token_1", payload)

        store.revoked?("token_1").should be_false
      end

      it "returns false for unknown token" do
        store = InMemoryStore.new

        store.revoked?("unknown_token").should be_false
      end
    end

    describe "#valid?" do
      it "returns true for non-revoked token" do
        store = InMemoryStore.new

        store.valid?("token_1").should be_true
      end

      it "returns false for revoked token" do
        store = InMemoryStore.new
        store.revoke("token_1")

        store.valid?("token_1").should be_false
      end
    end

    describe "#each (Enumerable)" do
      it "iterates over revoked tokens" do
        store = InMemoryStore.new
        store.revoke("token_1")
        store.revoke("token_2")
        store.revoke("token_3")

        revoked_tokens = [] of String
        store.each { |token_id| revoked_tokens << token_id }

        revoked_tokens.size.should eq 3
        revoked_tokens.should contain("token_1")
        revoked_tokens.should contain("token_2")
        revoked_tokens.should contain("token_3")
      end

      it "yields nothing when no tokens are revoked" do
        store = InMemoryStore.new

        count = 0
        store.each { count += 1 }
        count.should eq 0
      end
    end

    describe "integration scenarios" do
      it "handles store, revoke, and fetch operations together" do
        store = InMemoryStore.new
        payload = {"cid" => "client_1", "scope" => "read"} of String => (String | Int64 | Bool | Float64)

        store.store("token_1", payload)
        store.fetch("token_1")["cid"].should eq "client_1"

        store.revoke("token_1")
        store.revoked?("token_1").should be_true

        # Can still fetch revoked token payload
        store.fetch("token_1")["cid"].should eq "client_1"
      end

      it "maintains separate storage for payloads and revocations" do
        store = InMemoryStore.new
        payload1 = {"cid" => "client_1"} of String => (String | Int64 | Bool | Float64)
        payload2 = {"cid" => "client_2"} of String => (String | Int64 | Bool | Float64)

        store.store("token_1", payload1)
        store.store("token_2", payload2)
        store.revoke("token_1")

        store.revoked?("token_1").should be_true
        store.revoked?("token_2").should be_false
        store.fetch("token_2")["cid"].should eq "client_2"
      end
    end
  end
end

module Authly
  # A store that only implements the abstract methods, as documented for custom stores.
  class MinimalTokenStore
    include TokenStore

    @revoked = Set(String).new

    def store(token_id : String, payload)
    end

    def fetch(token_id : String)
      raise Error.invalid_token
    end

    def revoke(token_id : String)
      @revoked.add(token_id)
    end

    def revoked?(token_id : String) : Bool
      @revoked.includes?(token_id)
    end

    def valid?(token_id : String) : Bool
      !revoked?(token_id)
    end
  end

  # Notes for how long each revocation has to be kept.
  class LifetimeStore < InMemoryStore
    getter lifetimes = [] of Time::Span
    getter endless = 0

    def revoke(token_id : String, ttl : Time::Span)
      @lifetimes << ttl
      super
    end

    def revoke(token_id : String)
      @endless += 1
      super
    end

    def consume(token_id : String, ttl : Time::Span) : Bool
      @lifetimes << ttl
      super
    end

    def consume(token_id : String) : Bool
      @endless += 1
      super
    end
  end

  describe "what InMemoryStore keeps" do
    payload = ->(exp : Time) do
      {"cid" => "1", "exp" => exp.to_unix} of String => (String | Int64 | Bool | Float64)
    end

    it "lets go of tokens that have expired, and of no other" do
      store = InMemoryStore.new
      store.store("live", payload.call(1.hour.from_now))
      store.store("endless", {"cid" => "1"} of String => (String | Int64 | Bool | Float64))
      5_000.times { |i| store.store("old_#{i}", payload.call(1.minute.ago)) }

      store.size.should be <= InMemoryStore::SWEEP_THRESHOLD
      store.fetch("live")["cid"].should eq "1"
      store.fetch("endless")["cid"].should eq "1"
    end

    it "lets go of revocations whose time is over, and of no other" do
      store = InMemoryStore.new
      store.revoke("for good")
      store.revoke("for an hour", 1.hour)
      5_000.times { |i| store.consume("used_#{i}", 0.seconds) }

      store.size.should be <= InMemoryStore::SWEEP_THRESHOLD
      store.revoked?("for good").should be_true
      store.revoked?("for an hour").should be_true
      store.consume("for an hour", 1.hour).should be_false
    end

    it "keeps everything that still counts, however much there is" do
      store = InMemoryStore.new
      2_000.times { |i| store.consume("used_#{i}", 1.hour).should be_true }
      store.count { |_| true }.should eq 2_000
      store.consume("used_0", 1.hour).should be_false
    end

    it "never shortens a revocation" do
      store = InMemoryStore.new
      store.revoke("a")
      store.revoke("a", 0.seconds)
      store.revoked?("a").should be_true
    end

    it "is told when a used refresh token or code can be forgotten" do
      kept = Authly.config.token_store
      store = Authly.config.token_store = LifetimeStore.new
      begin
        refresh = AccessToken.new("1", "read").refresh_token.not_nil!
        Authly.access_token("refresh_token", client_id: "1", client_secret: "secret", refresh_token: refresh)
        store.lifetimes.last.should be_close(Authly.config.refresh_ttl + TokenStore::KEPT_AFTER, 5.seconds)

        Authly.revoke(AccessToken.new("1", "read").access_token)
        store.lifetimes.last.should be_close(Authly.config.access_ttl + TokenStore::KEPT_AFTER, 5.seconds)

        code = Authly.code("code", "1", "https://www.example.com/callback", "read").to_s
        Authly.access_token("authorization_code", client_id: "1", client_secret: "secret",
          redirect_uri: "https://www.example.com/callback", code: code)
        store.lifetimes.last.should be_close(Authly.config.code_ttl + TokenStore::KEPT_AFTER, 5.seconds)
        store.endless.should eq 0
      ensure
        Authly.config.token_store = kept
      end
    end
  end

  describe "TokenStore#consume" do
    {InMemoryStore.new, MinimalTokenStore.new}.each do |store|
      it "revokes an id once and reports only the first call (#{store.class})" do
        store.consume("one_time").should be_true
        store.revoked?("one_time").should be_true
        store.consume("one_time").should be_false
      end
    end
  end
end
