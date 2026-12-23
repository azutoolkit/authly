module Authly
  ERROR_MSG = {
    invalid_redirect_uri:   "Invalid redirect uri",
    invalid_state:          "Invalid state",
    invalid_scope:          "Invalid scope value in the request",
    invalid_client:         "Client authentication failed, such as if the request contains an invalid client ID or secret.",
    invalid_request:        "The request is missing a parameter so the server can't proceed with the request",
    invalid_grant:          "The authorization code is invalid or expired.",
    invalid_response_type:  "The response type is invalid.",
    owner_credentials:      "Invalid owner credentials",
    unauthorized_client:    "This client is not authorized to use the requested grant type",
    unsupported_grant_type: "Invalid or unknown grant type",
    access_denied:          "The user or authorization server denied the request",
    unsupported_token_type: "The authorization server does not support the presented token type",
    invalid_token:          "The token is invalid or expired",
    authorization_pending:  "The authorization request is still pending; the client should retry the request",
    slow_down:              "The client is polling too frequently and should slow down",
    expired_token:          "The device code has expired; the client should request a new device authorization",
    expired_challenge:      "The challenge has expired; the client should request a new challenge",
    invalid_request_uri:    "The request_uri is invalid, expired, or does not exist",
    invalid_request_object: "The request object is invalid or malformed",
    invalid_target:         "The requested resource is invalid, unknown, or not allowed for this client",
    invalid_dpop_proof:     "The DPoP proof is missing, invalid or was used before",
    use_dpop_nonce:         "The DPoP proof must carry the nonce of the DPoP-Nonce header",
  }

  class Error(Code) < Exception
    def self.invalid_client
      raise Error(401).new(:invalid_client)
    end

    def self.expired_challenge
      raise Error(400).new(:expired_challenge)
    end

    def self.invalid_token
      raise Error(400).new(:invalid_token)
    end

    def self.unsupported_token_type
      raise Error(400).new(:unsupported_token_type)
    end

    def self.owner_credentials
      raise Error(400).new(:owner_credentials)
    end

    def self.unsupported_grant_type
      raise Error(400).new(:unsupported_grant_type)
    end

    def self.unauthorized_client
      raise Error(401).new(:unauthorized_client)
    end

    def self.invalid_redirect_uri
      raise Error(400).new(:invalid_redirect_uri)
    end

    def self.invalid_request
      raise Error(400).new(:invalid_request)
    end

    def self.invalid_state
      raise Error(400).new(:invalid_state)
    end

    def self.invalid_grant
      raise Error(400).new(:invalid_grant)
    end

    def self.invalid_scope
      raise Error(400).new(:invalid_scope)
    end

    def self.invalid_target
      raise Error(400).new(:invalid_target)
    end

    def self.invalid_dpop_proof
      raise Error(400).new(:invalid_dpop_proof)
    end

    def self.use_dpop_nonce
      raise Error(400).new(:use_dpop_nonce)
    end

    def self.invalid_response_type
      raise Error(400).new(:invalid_response_type)
    end

    def self.access_denied
      raise Error(400).new(:access_denied)
    end

    def self.authorization_pending
      raise Error(400).new(:authorization_pending)
    end

    def self.slow_down
      raise Error(400).new(:slow_down)
    end

    def self.expired_token
      raise Error(400).new(:expired_token)
    end

    def self.invalid_request_uri
      raise Error(400).new(:invalid_request_uri)
    end

    def self.invalid_request_object
      raise Error(400).new(:invalid_request_object)
    end

    def self.bad_request(type : Symbol)
      raise Error(400).new(type)
    end

    getter code : Int32 = Code
    getter type : Symbol

    def initialize(@type)
      super "#{ERROR_MSG[@type]}"
    end
  end
end
