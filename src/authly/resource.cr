require "uri"

module Authly
  # Resource indicators (RFC 8707): the `resource` parameters of an authorization or token request name where the
  # token will be used, and become its `aud`. A resource must be an absolute URI without a fragment, and one the
  # client is allowed (`Configuration#resources`); otherwise the request is refused with `invalid_target`. A grant
  # that was bound to resources before (an authorization code, a refresh token) may narrow them, never widen them.
  module Resource
    # The resources named by `values` (each may hold several, separated by spaces), without repeats.
    def self.parse(values : Enumerable(String)) : Array(String)
      list = values.flat_map(&.split(' ', remove_empty: true)).uniq!
      list.each { |value| raise Error.invalid_target unless valid?(value) }
      list
    end

    def self.valid?(value : String) : Bool
      uri = URI.parse(value)
      uri.absolute? && !uri.host.to_s.empty? && uri.fragment.nil?
    rescue URI::Error
      false
    end

    # Whether `client_id` may ask for every one of `resources`.
    def self.allowed?(client_id : String, resources : Array(String)) : Bool
      return true if resources.empty?
      allowed = Authly.config.resources[client_id]? || return false
      resources.all? { |resource| allowed.includes?(resource) }
    end

    # The resources a token is for: those asked for, inside those the grant was bound to (all of them when none
    # is asked for), and allowed to the client.
    def self.grant(client_id : String, requested : Array(String), bound : Array(String)?) : Array(String)
      resources =
        if bound.nil? || bound.empty?
          requested
        elsif requested.empty?
          bound
        else
          raise Error.invalid_target unless requested.all? { |resource| bound.includes?(resource) }
          requested
        end
      raise Error.invalid_target unless allowed?(client_id, resources)
      resources
    end

    # The `aud` claim for `resources`: a string for one, an array for several, nil for none.
    def self.audience(resources : Array(String)) : JSON::Any?
      case resources.size
      when 0 then nil
      when 1 then JSON::Any.new(resources.first)
      else        JSON::Any.new(resources.map { |resource| JSON::Any.new(resource) })
      end
    end

    # A space-separated list, as codes, refresh tokens and authorization requests carry it, back into resources.
    def self.split(list : String?) : Array(String)
      list.to_s.split(' ', remove_empty: true)
    end
  end
end
