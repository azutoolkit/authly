module Authly
  class DeviceAuthorizationHandler
    def self.handle(context)
      DPoP.offer_nonce(context)
      # Extract parameters from the request
      params = context.request.form_params
      client_id = params["client_id"]?
      scope = params.fetch("scope", "read")

      # Check if client_id is missing
      if !client_id || client_id.empty?
        ResponseHelper.write(context, 400, "application/json", {
          "error"             => "invalid_request",
          "error_description" => "Missing required parameter: client_id",
        }.to_json)
        return
      end

      # Validate client
      unless Authly.clients.any? { |client| client.id == client_id }
        ResponseHelper.write(context, 401, "application/json", {
          "error"             => "invalid_client",
          "error_description" => "Client authentication failed",
        }.to_json)
        return
      end

      # A scope the client may not have is refused here, before anyone is shown a user code for it
      raise Error.invalid_scope unless Authly.clients.allowed_scopes?(client_id, scope)

      # Nor does anybody see a code for a resource the client may not ask a token for (RFC 8707)
      resources = Resource.parse(params.fetch_all("resource"))
      raise Error.invalid_target unless Resource.allowed?(client_id, resources)

      # Create device authorization, bound to the device's key when it proves to hold one
      device_data = DeviceCode.create_device_authorization(client_id, scope, resources.empty? ? nil : resources, DPoP.request_key(context))

      # Return device authorization response
      verification_uri = "#{Authly.config.issuer}/device"
      response = {
        "device_code"               => device_data.device_code,
        "user_code"                 => device_data.user_code,
        "verification_uri"          => verification_uri,
        "verification_uri_complete" => "#{verification_uri}?user_code=#{device_data.user_code}",
        "expires_in"                => 900, # 15 minutes
        "interval"                  => device_data.interval,
      }

      ResponseHelper.write(context, 200, "application/json", response.to_json)
    rescue e : Error
      ResponseHelper.write(context, e.code, "application/json", {
        "error"             => e.type.to_s,
        "error_description" => e.message,
      }.to_json)
    rescue e : KeyError
      ResponseHelper.write(context, 400, "application/json", {
        "error"             => "invalid_request",
        "error_description" => e.message,
      }.to_json)
    end
  end
end
