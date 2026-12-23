module Authly
  class PARHandler
    IGNORED_PARAMS = ["user_id", "consent", "client_secret"]

    def self.handle(context)
      DPoP.offer_nonce(context)

      # Extract and authenticate client
      client_id, client_secret = ClientAuthentication.credentials(context)

      unless client_id && client_secret
        ResponseHelper.write(context, 400, "application/json", {
          error:             "invalid_client",
          error_description: "Client authentication required",
        }.to_json)
        return
      end

      # Authenticate the client
      unless Authly.clients.authorized?(client_id, client_secret)
        ResponseHelper.write(context, 401, "application/json", {
          error:             "invalid_client",
          error_description: "Client authentication failed",
        }.to_json)
        return
      end

      # Extract authorization parameters from the request body
      params = context.request.form_params

      # Validate required parameters
      response_type = params["response_type"]?
      redirect_uri = params["redirect_uri"]?

      unless response_type
        ResponseHelper.write(context, 400, "application/json", {
          error:             "invalid_request",
          error_description: "Missing required parameter: response_type",
        }.to_json)
        return
      end

      unless redirect_uri
        ResponseHelper.write(context, 400, "application/json", {
          error:             "invalid_request",
          error_description: "Missing required parameter: redirect_uri",
        }.to_json)
        return
      end

      # Validate redirect URI
      unless Authly.clients.valid_redirect?(client_id, redirect_uri)
        ResponseHelper.write(context, 400, "application/json", {
          error:             "invalid_request",
          error_description: "Invalid redirect_uri",
        }.to_json)
        return
      end

      # Validate response type
      unless ["code", "token"].includes?(response_type)
        ResponseHelper.write(context, 400, "application/json", {
          error:             "invalid_request",
          error_description: "Unsupported response_type",
        }.to_json)
        return
      end

      # Build parameter hash to store
      stored_params = Hash(String, String).new

      # Store all authorization parameters
      # `user_id` and `consent` are never taken from a request; the authorization endpoint ignores them
      # and a client has no business pushing them.
      params.each do |key, value|
        next if IGNORED_PARAMS.includes?(key)
        stored_params[key] = value
      end

      # Every `resource` (RFC 8707), which the loop above would cut down to the last one
      stored_params["resource"] = params.fetch_all("resource").join(' ') if params.has_key?("resource")

      stored_params["dpop_jkt"] = dpop_key(context)

      # Ensure client_id is stored
      stored_params["client_id"] = client_id

      # Generate unique request_uri
      request_uri = generate_request_uri

      # Store the PAR data
      ttl = Authly.config.par_ttl
      Authly.config.par_store.store(request_uri, stored_params, client_id, ttl)

      # Return the request_uri and expiration
      response = {
        request_uri: request_uri,
        expires_in:  ttl.total_seconds.to_i,
      }

      ResponseHelper.write(context, 201, "application/json", response.to_json)
    rescue e : Error
      ResponseHelper.write(context, e.code, "application/json", {
        error:             e.type.to_s,
        error_description: e.message,
      }.to_json)
    rescue e : Exception
      # The message may name a store's address: it is logged, never sent
      Log.error(exception: e) { "Pushed authorization request failed" }
      ResponseHelper.write(context, 500, "application/json", {
        error:             "server_error",
        error_description: "The pushed authorization request could not be processed",
      }.to_json)
    end

    # The DPoP key the code will be bound to: the `dpop_jkt` parameter's, the proof's, or both when they agree (RFC 9449
    # section 10.1); empty for none.
    private def self.dpop_key(context) : String
      asked = context.request.form_params.fetch_all("dpop_jkt").join(' ').presence
      proven = DPoP.request_key(context)
      return proven || "" unless asked
      raise Error.invalid_request unless DPoP.thumbprint?(asked) && (proven.nil? || proven == asked)
      asked
    end

    # Generate a unique request_uri following RFC 9126 format
    private def self.generate_request_uri : String
      random_part = Random::Secure.hex(16)
      "urn:ietf:params:oauth:request_uri:#{random_part}"
    end
  end
end
