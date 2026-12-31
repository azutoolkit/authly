module Authly
  # Raise it from a `TokenStore` that cannot be reached (Redis down, connection refused). Resource
  # servers then answer 503 instead of 401. `IO::Error` (so `Socket::Error`) counts as the same.
  class StoreUnavailable < Exception
  end

  # The contract of a token store: `fetch` raises `Authly::Error` (`Error.invalid_token`) for a token
  # it does not know, and `StoreUnavailable` when the store is down. Any other exception from a store
  # is treated as "not a valid token" (401), never as an outage, so a store that raises `KeyError` for
  # an unknown token does not let clients make the server answer 503.
  module TokenStore
    # A record about a token is kept this much longer than the token, for clocks that differ.
    KEPT_AFTER = 1.minute

    # How long a record about a token that expires at `exp` has to be kept; nil when it does not say.
    def self.ttl(exp : JSON::Any?) : Time::Span?
      ending = exp.try(&.as_i64?) || return
      {Time.unix(ending) - Time.utc, Time::Span.zero}.max + KEPT_AFTER
    end

    # Revokes the token `token_id` in `store`, for as long as a token that expires at `exp` can still be presented.
    def self.revoke(store : TokenStore, token_id : String, exp : JSON::Any?)
      (left = ttl(exp)) ? store.revoke(token_id, left) : store.revoke(token_id)
    end

    # `consume` in `store`, likewise.
    def self.consume(store : TokenStore, token_id : String, exp : JSON::Any?) : Bool
      (left = ttl(exp)) ? store.consume(token_id, left) : store.consume(token_id)
    end

    abstract def store(token_id : String, payload)
    abstract def fetch(token_id : String)
    abstract def revoke(token_id : String)
    abstract def revoked?(token_id : String) : Bool
    abstract def valid?(token_id : String) : Bool

    # Revoke `token_id` for `ttl` only: the revocation can be forgotten afterwards, because everything it covers has
    # expired by then (the family of a refresh token is revoked for `refresh_ttl`). A store that can expire keys
    # (Redis `SET key 1 EX ttl`) should override this so the revocation set does not grow forever; the default
    # keeps the revocation until the store drops it.
    def revoke(token_id : String, ttl : Time::Span)
      revoke(token_id)
    end

    # `consume` for a credential that only lives `ttl`: the record can be forgotten afterwards. The default ignores
    # the TTL; a store that expires keys (Redis `SET key 1 NX EX ttl`) should override it.
    def consume(token_id : String, ttl : Time::Span) : Bool
      consume(token_id)
    end

    # Revoke `token_id` and report whether this call was the one that revoked it, so a
    # one-time credential can be redeemed by exactly one of several concurrent requests.
    # The default is check-then-revoke; a shared store should override it with an atomic
    # operation (for Redis, `SET NX`).
    def consume(token_id : String) : Bool
      return false if revoked?(token_id)
      revoke(token_id)
      true
    end
  end

  # Keeps tokens and revocations in this process, each for as long as it can matter: a token until its `exp`, a
  # revocation given a TTL until that is over. A revocation without one, and a token without `exp`, are kept for good.
  class InMemoryStore
    include Authly::TokenStore
    include Enumerable(String)

    alias TokenPayload = String | Int64 | Bool | Float64

    # What is over is removed when the store has grown to this many records, and then each time it has doubled what
    # was left: at most half of what is kept is over, and a write costs the same whatever the size.
    SWEEP_THRESHOLD = 256

    @sweep_at = SWEEP_THRESHOLD
    @mutex = Mutex.new

    def initialize
      # The revoked tokens by their jti, with the time the revocation may be forgotten (nil: never)
      @revoked_tokens = {} of String => Time?
      @tokens = {} of String => Hash(String, TokenPayload)
    end

    # Implement the each method to make the class enumerable
    def each(&)
      @mutex.synchronize { live_revocations }.each { |jti| yield jti }
    end

    # Method to store a token by its jti
    def store(token_id : String, payload)
      @mutex.synchronize do
        make_room
        @tokens[token_id] = payload
      end
    end

    def fetch(token_id : String)
      @mutex.synchronize { @tokens[token_id]? } || raise Error.invalid_token
    end

    # Method to revoke a token by its jti. The revocation of a token kept here is not needed once that has expired.
    def revoke(token_id : String)
      @mutex.synchronize { record(token_id, ending_of(token_id)) }
    end

    def revoke(token_id : String, ttl : Time::Span)
      @mutex.synchronize { record(token_id, ttl.from_now) }
    end

    # Method to check if a token's jti has been revoked
    def revoked?(token_id : String) : Bool
      @mutex.synchronize { revoked_now?(token_id) }
    end

    def valid?(token_id : String) : Bool
      !revoked?(token_id)
    end

    def consume(token_id : String) : Bool
      @mutex.synchronize { revoked_now?(token_id) ? false : record(token_id, nil) }
    end

    def consume(token_id : String, ttl : Time::Span) : Bool
      @mutex.synchronize { revoked_now?(token_id) ? false : record(token_id, ttl.from_now) }
    end

    # How many tokens and revocations are kept.
    def size : Int32
      @mutex.synchronize { @tokens.size + @revoked_tokens.size }
    end

    private def revoked_now?(token_id : String) : Bool
      return false unless @revoked_tokens.has_key?(token_id)
      !over?(@revoked_tokens[token_id])
    end

    private def ending_of(token_id : String) : Time?
      exp = @tokens[token_id]?.try(&.["exp"]?)
      Time.unix(exp) + KEPT_AFTER if exp.is_a?(Int64)
    end

    # A revocation is never shortened by a later one.
    private def record(token_id : String, ending : Time?) : Bool
      make_room
      if @revoked_tokens.has_key?(token_id)
        known = @revoked_tokens[token_id]
        ending = known && ending ? {known, ending}.max : nil
      end
      @revoked_tokens[token_id] = ending
      true
    end

    private def live_revocations : Array(String)
      @revoked_tokens.compact_map { |jti, ending| jti unless over?(ending) }
    end

    private def make_room
      return if @tokens.size + @revoked_tokens.size < @sweep_at
      now = Time.utc.to_unix
      @tokens.reject! { |_, payload| (exp = payload["exp"]?).is_a?(Int64) && exp < now }
      @revoked_tokens.reject! { |_, ending| over?(ending) }
      @sweep_at = {SWEEP_THRESHOLD, (@tokens.size + @revoked_tokens.size) * 2}.max
    end

    private def over?(ending : Time?) : Bool
      !ending.nil? && Time.utc >= ending
    end
  end
end
