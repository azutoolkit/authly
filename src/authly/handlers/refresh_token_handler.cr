module Authly
  class RefreshTokenHandler
    def self.handle(context : HTTP::Server::Context)
      DPoP.offer_nonce(context)

      # Extract parameters from the request
      client_id = ClientAuthentication.authenticate(context)
      return unless client_id
      _, client_secret = ClientAuthentication.credentials(context)
      refresh_token = context.request.form_params["refresh_token"]?

      # Ensure all required parameters are present
      unless client_id && client_secret && refresh_token
        ResponseHelper.write(context, 400, "application/json", {"error" => "missing_parameters"}.to_json)
        return
      end

      # A refresh token bound to a DPoP key is redeemed with a proof by that key, and the new tokens stay bound to it.
      dpop_jkt = DPoP.token_request_key(context)
      token = Authly.access_token("refresh_token", client_id: client_id, client_secret: client_secret, refresh_token: refresh_token,
        scope: context.request.form_params["scope"]?, resource: context.request.form_params.fetch_all("resource"), dpop_jkt: dpop_jkt)
      ResponseHelper.write(
        context,
        200,
        "application/json",
        {
          refresh_token: token.refresh_token,
          access_token:  token.access_token,
          token_type:    token.token_type,
          expires_in:    token.expires_in,
        }.to_json
      )
    rescue e : Error
      ResponseHelper.write(context, e.code, "application/json", {"error" => e.type.in?(:use_dpop_nonce, :invalid_dpop_proof) ? e.type.to_s : e.message}.to_json)
    end
  end
end
