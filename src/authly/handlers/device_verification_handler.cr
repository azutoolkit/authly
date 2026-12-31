require "html"
require "digest/sha256"

module Authly
  # The page where a signed-in resource owner approves or denies a device. The owner is the one
  # `Authly.config.authenticate_user` returns; the form never names the approving user, and carries a
  # signed token (see `FormToken`) bound to that owner as its anti-CSRF token.
  class DeviceVerificationHandler
    DEVICE = "device"

    def self.handle(context)
      authenticator = Authly.config.authenticate_user
      return not_configured(context) unless authenticator

      case context.request.method
      when "GET"
        handle_get(context, authenticator)
      when "POST"
        handle_post(context, authenticator)
      else
        ResponseHelper.write(context, 405, "text/plain", "Method not allowed")
      end
    end

    private def self.not_configured(context)
      Log.error { "Authly.config.authenticate_user is not set: the device verification page refuses every request" }
      ResponseHelper.write(context, 500, "text/plain",
        "Device verification is not configured: set Authly.config.authenticate_user")
    end

    private def self.handle_get(context, authenticator)
      subject = signed_in_subject(context, authenticator)
      return unless subject

      user_code = context.request.query_params["user_code"]?
      pending = nil
      if user_code
        return if too_many_attempts?(context, subject)
        pending = find_pending(user_code)
      end
      page = render_verification_page(context.request.path, user_code, pending, form_token(subject))
      ResponseHelper.write_page(context, 200, page)
    end

    private def self.handle_post(context, authenticator)
      subject = signed_in_subject(context, authenticator)
      return unless subject
      return unless valid_form?(context, subject)

      return if too_many_attempts?(context, subject)

      params = context.request.form_params
      device_data = find_pending(params.fetch("user_code", ""))

      unless device_data
        ResponseHelper.write_page(context, 400, render_error_page("Invalid or expired user code"))
        return
      end

      decide(context, device_data, params.fetch("action", ""), subject)
    end

    private def self.decide(context, device_data, action : String, subject : String)
      unless action == "approve" || action == "deny"
        return ResponseHelper.write(context, 400, "text/plain", "Invalid action")
      end
      return already_decided(context) unless decidable?(device_data)

      action == "approve" ? approve(context, device_data, subject) : deny(context, device_data)
    rescue e : StoreUnavailable | IO::Error
      # The decision was claimed but could not be saved: the code stays undecided and unclaimable until it expires
      # (the claim has its TTL), so the device has to ask for a new one.
      Log.error { "Device decision could not be saved (#{e.class})" }
      ResponseHelper.write_page(context, 503, render_error_page("Try again with a new code"))
    end

    private def self.approve(context, device_data, subject : String)
      device_data.verified = true
      device_data.user_id = subject
      Authly.config.device_code_store.update(device_data.device_code, device_data)

      ResponseHelper.write_page(context, 200, render_success_page)
    end

    # The device is told `access_denied` (RFC 8628 3.5) for as long as the code lives, so the flag is kept, not the record dropped.
    private def self.deny(context, device_data)
      device_data.denied = true
      Authly.config.device_code_store.update(device_data.device_code, device_data)

      ResponseHelper.write_page(context, 200, render_denied_page)
    end

    # A code is decided once, by one owner: a second approval (another owner taking over a code that was
    # approved), a denial of an approved code or an approval of a denied one is refused. The token store arbitrates
    # when two requests decide at once.
    private def self.decidable?(device_data : DeviceCodeData) : Bool
      return false if device_data.verified? || device_data.denied?

      remaining = {device_data.expires_at - Time.utc, 1.second}.max
      Authly.config.token_store.consume(decision_key(device_data.device_code), remaining)
    end

    # The device code is a credential: the token store only sees its digest.
    def self.decision_key(device_code : String) : String
      "device-decision:#{Digest::SHA256.hexdigest(device_code)}"
    end

    private def self.already_decided(context)
      ResponseHelper.write_page(context, 400, render_error_page("This code has already been used"))
    end

    # The token must be genuine, issued to this very owner and not used before.
    private def self.valid_form?(context, subject : String) : Bool
      claims = FormToken.verify(DEVICE, context.request.form_params.fetch("csrf_token", ""))
      status = form_status(claims, subject)
      return true unless status

      ResponseHelper.write(context, status, "text/plain", "Invalid or expired form token")
      false
    end

    private def self.form_status(claims : Hash(String, String)?, subject : String) : Int32?
      return 400 unless claims
      return 403 unless claims["subject"]? == subject

      nonce = claims["nonce"]?
      return 400 unless nonce && Authly.config.state_store.consume(nonce)

      nil
    end

    private def self.form_token(subject : String) : String
      nonce = Random::Secure.hex(16)
      Authly.config.state_store.store(nonce, Authly.config.consent_ttl)
      FormToken.issue(DEVICE, {"subject" => subject, "nonce" => nonce}, Authly.config.consent_ttl)
    end

    private def self.signed_in_subject(context, authenticator) : String?
      subject = authenticator.call(context).try(&.strip).presence
      return subject if subject

      if login_url = Authly.config.login_url
        ResponseHelper.redirect(context, login_url.call(context))
      else
        ResponseHelper.write(context, 401, "application/json", {
          error:             "login_required",
          error_description: "The resource owner must sign in",
        }.to_json)
      end
      nil
    end

    # The device authorization behind a user code, so the owner sees what they are approving (RFC 8628 5.4).
    # A well-formed, known, unexpired user code; nil for anything else.
    private def self.find_pending(input : String) : DeviceCodeData?
      code = DeviceCode.normalize_user_code(input)
      data = code && Authly.config.device_code_store.fetch_by_user_code(code)
      data if data && !data.expired?
    end

    # Every lookup of a user code is counted, per signed-in owner and per source (`Authly.config.attempt_source`),
    # with one atomic `increment` each (see `AttemptLimiter`). Past the limit even a right code is refused until the
    # window passes. A legitimate approval is two lookups: the page and the form.
    private def self.too_many_attempts?(context, subject : String) : Bool
      config = Authly.config
      counts = attempt_keys(context, subject).map { |key| config.attempt_limiter.increment(key, config.device_attempt_window) }
      return false unless counts.any? { |count| count > config.device_attempt_limit }

      context.response.headers["Retry-After"] = config.device_attempt_window.total_seconds.to_i.to_s
      ResponseHelper.write_page(context, 429, render_error_page("Too many attempts. Try again later."))
      true
    end

    private def self.attempt_keys(context, subject : String) : Array(String)
      keys = ["device:subject:#{subject}"]
      Authly.config.attempt_source.call(context).try { |source| keys << "device:source:#{source}" }
      keys
    end

    private def self.request_details(data : DeviceCodeData?) : String
      return "" unless data
      lines = ["Client: #{data.client_id}", "Requested Scopes: #{data.scope}"]
      data.resources.try { |resources| lines << "For: #{resources.join(' ')}" unless resources.empty? }
      lines.map { |line| "<p>#{HTML.escape(line)}</p>" }.join("\n            ")
    end

    private def self.render_verification_page(path : String, user_code : String?, pending : DeviceCodeData?, csrf_token : String)
      <<-HTML
        <html>
          <head>
            <title>Device Verification</title>
            <style>
              body { font-family: Arial, sans-serif; max-width: 500px; margin: 50px auto; padding: 20px; }
              input[type="text"] { width: 100%; padding: 10px; font-size: 16px; margin: 10px 0; }
              button { padding: 10px 20px; margin: 5px; font-size: 16px; cursor: pointer; }
              .approve { background-color: #4CAF50; color: white; border: none; }
              .deny { background-color: #f44336; color: white; border: none; }
            </style>
          </head>
          <body>
            <h1>Device Verification</h1>
            <p>Enter the code shown on your device:</p>
            #{request_details(pending)}
            <form action="#{HTML.escape(path)}" method="post">
              <input type="hidden" name="csrf_token" value="#{HTML.escape(csrf_token)}">
              <input type="text" name="user_code" placeholder="XXXX-XXXX" value="#{HTML.escape(user_code.to_s)}" required autofocus pattern="[A-Z0-9-]{9}">
              <div>
                <button type="submit" name="action" value="approve" class="approve">Approve</button>
                <button type="submit" name="action" value="deny" class="deny">Deny</button>
              </div>
            </form>
          </body>
        </html>
        HTML
    end

    private def self.render_success_page
      <<-HTML
        <html>
          <head>
            <title>Success</title>
            <style>
              body { font-family: Arial, sans-serif; max-width: 500px; margin: 50px auto; padding: 20px; text-align: center; }
              .success { color: #4CAF50; font-size: 48px; }
            </style>
          </head>
          <body>
            <div class="success">✓</div>
            <h1>Device Authorized!</h1>
            <p>You can now close this window and return to your device.</p>
          </body>
        </html>
        HTML
    end

    private def self.render_denied_page
      <<-HTML
        <html>
          <head>
            <title>Access Denied</title>
            <style>
              body { font-family: Arial, sans-serif; max-width: 500px; margin: 50px auto; padding: 20px; text-align: center; }
              .error { color: #f44336; font-size: 48px; }
            </style>
          </head>
          <body>
            <div class="error">✗</div>
            <h1>Access Denied</h1>
            <p>You have denied access to this device.</p>
          </body>
        </html>
        HTML
    end

    private def self.render_error_page(message : String)
      <<-HTML
        <html>
          <head>
            <title>Error</title>
            <style>
              body { font-family: Arial, sans-serif; max-width: 500px; margin: 50px auto; padding: 20px; }
              .error { color: #f44336; }
            </style>
          </head>
          <body>
            <h1 class="error">Error</h1>
            <p>#{HTML.escape(message)}</p>
            <a href="">Try again</a>
          </body>
        </html>
        HTML
    end
  end
end
