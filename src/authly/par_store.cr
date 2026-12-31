module Authly
  # PAR (Pushed Authorization Request) data structure
  struct PARData
    getter params : Hash(String, String)
    getter client_id : String
    getter expires_at : Time

    def initialize(@params : Hash(String, String), @client_id : String, @expires_at : Time)
    end

    def expired? : Bool
      Time.utc >= @expires_at
    end
  end

  # Abstract module for PAR storage
  module PARStore
    abstract def store(request_uri : String, params : Hash(String, String), client_id : String, ttl : Time::Span = 90.seconds)
    abstract def fetch(request_uri : String) : PARData?

    # Single use: true to exactly one caller of a stored, unexpired request_uri, false for every other
    # (replay, unknown, expired). The authorization endpoint uses ONLY this as its gate, so it must be one
    # atomic delete-and-report operation (Redis `DEL` returning 1, SQL `DELETE` with affected rows), never
    # a `fetch`/`valid?` followed by a delete.
    abstract def consume(request_uri : String) : Bool
    abstract def valid?(request_uri : String) : Bool
  end

  # In-memory implementation of PAR store
  class InMemoryPARStore
    include PARStore

    # Requests kept at most; past it the oldest are dropped, so a flood cannot grow the store without bound.
    MAX_ENTRIES = 50_000

    # Expired requests are removed when the store has grown to this many, and then each time it has doubled what was
    # left: at most half of what is kept has expired, and a write costs the same whatever the size.
    SWEEP_THRESHOLD = 256

    @sweep_at = SWEEP_THRESHOLD
    @store : Hash(String, PARData)
    @mutex = Mutex.new
    @default_ttl : Time::Span

    def initialize(@default_ttl : Time::Span = 90.seconds)
      @store = Hash(String, PARData).new
    end

    def store(request_uri : String, params : Hash(String, String), client_id : String, ttl : Time::Span = 90.seconds)
      expires_at = Time.utc + ttl
      @mutex.synchronize do
        sweep if @store.size >= @sweep_at
        @store.shift if @store.size >= MAX_ENTRIES && !@store.has_key?(request_uri)
        @store[request_uri] = PARData.new(params, client_id, expires_at)
      end
    end

    def fetch(request_uri : String) : PARData?
      par_data = @mutex.synchronize { @store[request_uri]? }
      return unless par_data
      return if par_data.expired?
      par_data
    end

    def consume(request_uri : String) : Bool
      par_data = @mutex.synchronize { @store.delete(request_uri) }
      !par_data.nil? && !par_data.expired?
    end

    def valid?(request_uri : String) : Bool
      par_data = @mutex.synchronize { @store[request_uri]? }
      !par_data.nil? && !par_data.expired?
    end

    def size : Int32
      @mutex.synchronize { @store.size }
    end

    # Clean up expired request URIs
    def cleanup_expired
      @mutex.synchronize { sweep }
    end

    private def sweep
      @store.reject! { |_uri, data| data.expired? }
      @sweep_at = {SWEEP_THRESHOLD, @store.size * 2}.max
    end
  end
end
