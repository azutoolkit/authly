module Authly
  class DeviceCode
    include GrantStrategy

    getter client_id : String
    getter device_code : String

    def initialize(@client_id : String, @device_code : String)
    end

    # RFC 8628 section 3.5: seconds added to the interval each time the device polls too fast.
    SLOW_DOWN_STEP = 5

    @user_id : String? = nil
    # The scope approved for the device, kept from the authorization that redemption deletes.
    @granted_scope : String? = nil
    # The authorization being redeemed, for what its approval says about the token.
    @approved : DeviceCodeData? = nil

    def authorized? : Bool
      validate!
      true
    end

    # The scope the owner approved at the verification page; nil until the device code is redeemed, so nothing
    # is learned from a code that is another client's, expired or still pending.
    def granted_scope : String?
      @granted_scope
    end

    # The owner who approved the device, so the token is about them and not about nobody.
    def subject : String?
      @user_id.try { |user_id| owner_subject(user_id) }
    end

    # The owner as the verification page named them, which is what the owner store is asked about.
    def id_token_owner : String?
      @user_id
    end

    # The resources the device code was issued or approved for (RFC 8707).
    def bound_resources : Array(String)?
      @approved.try(&.resources).try { |list| list unless list.empty? }
    end

    # An approval with an end is good for one token that ends then: a refresh token would go on without it.
    def issues_refresh? : Bool?
      false if @approved.try(&.token_expires_at)
    end

    # The token ends when the approval does, and is for its resource, also where the configuration names another audience.
    def issuance_options(options : IssuanceOptions?) : IssuanceOptions?
      ends_at = @approved.try(&.token_expires_at) || return options
      audience = resources.first? || options.try(&.audience) || Authly.config.token_audience || Authly.config.issuer
      IssuanceOptions.new(audience, ends_at, options.try(&.additional_claims) || {} of String => AdditionalClaim)
    end

    private def validate!
      device_data = Authly.config.device_code_store.fetch(@device_code)

      raise Error.invalid_grant unless device_data
      raise Error.invalid_grant if device_data.expired?
      raise Error.invalid_grant unless device_data.client_id == @client_id
      raise Error.invalid_grant unless key_presented?(device_data.dpop_jkt)

      raise Error.access_denied if device_data.denied?

      enforce_interval!(device_data)
      raise Error.authorization_pending unless device_data.verified?
      raise Error.invalid_scope unless scope_allowed?(device_data.scope)
      # The approval ended before the device came for its token
      raise Error.invalid_grant if device_data.token_expires_at.try { |ends_at| ends_at <= Time.utc }

      @approved = device_data
      redeem!(device_data.expires_at)
      @user_id = device_data.user_id
      @granted_scope = device_data.scope
    end

    # The client's allowed scopes may have shrunk since the device asked.
    private def scope_allowed?(scope : String) : Bool
      scope.empty? || Authly.clients.allowed_scopes?(@client_id, scope)
    end

    # A device that polls faster than the interval it was given is told to slow down and its interval grows;
    # the clock restarts at every poll, so hammering never gets through.
    private def enforce_interval!(device_data : DeviceCodeData)
      now = Time.utc
      last = device_data.last_polled_at
      too_fast = !last.nil? && now - last < device_data.interval.seconds
      device_data.interval += SLOW_DOWN_STEP if too_fast
      device_data.last_polled_at = now
      Authly.config.device_code_store.update(@device_code, device_data)
      raise Error.slow_down if too_fast
    end

    # An approval is good for one token, however many requests present the device code at once.
    # Past `expires_at` the code is refused by itself, and the record may go.
    private def redeem!(expires_at : Time)
      resources
      kept = {expires_at - Time.utc, Time::Span.zero}.max + TokenStore::KEPT_AFTER
      raise Error.invalid_grant unless Authly.config.token_store.consume("device-code:#{@device_code}", kept)
      Authly.config.device_code_store.delete(@device_code)
    end

    # No 0, 1, I or O. Eight of 32 characters are 40 bits, which the attempt limit at the verification page makes unguessable.
    USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    def self.generate_user_code : String
      # Generate a user-friendly code (e.g., "ABCD-EFGH")
      code = Array.new(8) { USER_CODE_ALPHABET[Random::Secure.rand(USER_CODE_ALPHABET.size)] }.join
      "#{code[0..3]}-#{code[4..7]}"
    end

    # What a person typed as "ABCD-EFGH" (any case, dash optional, surrounding blanks), or nil when it
    # cannot be a user code, so nothing malformed ever reaches a store.
    def self.normalize_user_code(input : String?) : String?
      code = input.to_s.strip.upcase.delete('-')
      return unless code.size == 8 && code.each_char.all? { |char| USER_CODE_ALPHABET.includes?(char) }
      "#{code[0..3]}-#{code[4..7]}"
    end

    def self.create_device_authorization(client_id : String, scope : String, resources : Array(String)? = nil, dpop_jkt : String? = nil) : DeviceCodeData
      device_code = Random::Secure.hex(32)
      user_code = generate_user_code
      expires_at = 15.minutes.from_now

      device_data = DeviceCodeData.new(
        device_code: device_code,
        user_code: user_code,
        client_id: client_id,
        scope: scope,
        expires_at: expires_at,
        interval: 5,
        resources: resources,
        dpop_jkt: dpop_jkt
      )

      Authly.config.device_code_store.store(device_code, device_data)
      device_data
    end
  end
end
