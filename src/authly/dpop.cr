require "digest/sha256"
require "base64"
require "uri"
require "crypto/subtle"
require "openssl/hmac"

module Authly
  # DPoP (RFC 9449): a token bound to a key the client holds. The client signs a short JWT (the proof) with its
  # private key for every request, naming the method and the URL; the token is bound to the key's thumbprint
  # (`cnf.jkt`), so a stolen token is useless without the key.
  #
  # The token endpoint binds a token when the request carries a `DPoP` header (`AccessTokenHandler`). A resource
  # server checks a request with `verify_resource_request`, or lets `Handler::Bearer` do it (`dpop_url:`).
  #
  # Proofs are checked for: `typ` `dpop+jwt`; an algorithm of `Configuration#dpop_signing_algorithms` with a public
  # key of the matching type in `jwk` (never a private one); the signature; `htm` and `htu` against the request
  # (`htu` without query and fragment); `iat` no further than `Configuration#dpop_proof_ttl` from now; `ath`, the
  # hash of the access token, at a resource server; and a `jti` not seen before within that window
  # (`Configuration#dpop_replay_limiter`: share it between nodes, as `AttemptLimiter` says).
  #
  # With `Configuration#require_dpop_nonce?` a proof must also carry a `nonce` this server gave out in a `DPoP-Nonce`
  # header within `Configuration#dpop_nonce_ttl`, so a proof cannot be made in advance (sections 8 and 9). A nonce is
  # its time and an HMAC over it: nothing is stored, and nodes that share the secret take each other's.
  module DPoP
    HEADER          = "DPoP"
    NONCE_HEADER    = "DPoP-Nonce"
    TYP             = "dpop+jwt"
    MAX_PROOF_BYTES = 8192
    MAX_JTI_BYTES   =  256

    # The algorithms a proof may be signed with, and the key type (and curve) each needs.
    KEY_TYPES = {
      "ES256" => {"EC", "P-256"},
      "ES384" => {"EC", "P-384"},
      "ES512" => {"EC", "P-521"},
      "EdDSA" => {"OKP", nil},
      "RS256" => {"RSA", nil},
      "PS256" => {"RSA", nil},
    }

    # JWK members that only a private key has: a proof that carries one is refused.
    PRIVATE_MEMBERS = %w[d p q dp dq qi oth k]

    # The members of each key type that its thumbprint is computed over (RFC 7638 section 3.2), in order.
    THUMBPRINT_MEMBERS = {
      "EC"  => %w[crv kty x y],
      "OKP" => %w[crv kty x],
      "RSA" => %w[e kty n],
    }

    # A proof that failed a check. The message says which, for logs; clients get `invalid_dpop_proof` only.
    class InvalidProof < Exception
    end

    # A proof without a nonce this server gave out lately, when it needs one. The client gets `use_dpop_nonce` and a
    # nonce to sign the next proof with.
    class NonceRequired < InvalidProof
    end

    # How far ahead of this node's clock the time of another node's nonce may be.
    NONCE_SKEW = 30.seconds

    # A checked proof: `jkt` is the thumbprint of the key that signed it.
    record Proof, jkt : String, jti : String, htm : String, htu : String, iat : Time, ath : String?

    # Checks `proof` for a request of `method` to `url` and answers it, or raises `InvalidProof`. With
    # `access_token` the proof must carry its hash (`ath`): every request to a resource server does.
    def self.verify_proof(proof : String, method : String, url : String, access_token : String? = nil,
                          configuration : Configuration = Authly.config, now : Time = Time.utc) : Proof
      raise InvalidProof.new("The proof is too large") if proof.bytesize > MAX_PROOF_BYTES
      header = unverified_header(proof)
      algorithm, jwk = signing_key(header, configuration)
      claims = verified_claims(proof, jwk, algorithm)

      jti = string_claim(claims, "jti")
      raise InvalidProof.new("The jti is too long") if jti.bytesize > MAX_JTI_BYTES
      htm = string_claim(claims, "htm")
      raise InvalidProof.new("The htm does not match the request") unless htm == method
      htu = string_claim(claims, "htu")
      raise InvalidProof.new("The htu does not match the request") unless normalize_url(htu) == normalize_url(url)
      iat = issued_at(claims, configuration, now)
      ath = claims["ath"]?.try(&.as_s?)
      if access_token
        raise InvalidProof.new("The ath does not match the access token") unless ath && Crypto::Subtle.constant_time_compare(ath, self.ath(access_token))
      end

      current_nonce!(claims, configuration, now)

      jkt = thumbprint(jwk)
      fresh!(jkt, jti, configuration)
      Proof.new(jkt, jti, htm, htu, iat, ath)
    end

    # Checks a request to a resource server that presents `token`, whose verified `claims` bind it to a key: the
    # request must carry exactly one proof, for its method and `url`, with the token's hash, signed by that key.
    # Raises `InvalidProof` otherwise, including when the token is bound to no key (a bearer token).
    def self.verify_resource_request(request : HTTP::Request, token : String, claims : Hash(String, JSON::Any), url : String,
                                     configuration : Configuration = Authly.config) : Proof
      jkt = bound_key(claims) || raise InvalidProof.new("The token is not bound to a key")
      proof = proof_header(request.headers) || raise InvalidProof.new("The request carries no proof")
      checked = verify_proof(proof, request.method, url, token, configuration)
      raise InvalidProof.new("The proof is signed by another key") unless Crypto::Subtle.constant_time_compare(checked.jkt, jkt)
      checked
    end

    # The thumbprint of the key the token is bound to (`cnf.jkt`), nil for a token bound to none.
    def self.bound_key(claims : Hash(String, JSON::Any)) : String?
      claims["cnf"]?.try(&.as_h?).try(&.["jkt"]?).try(&.as_s?)
    end

    # The request's proof: nil without a `DPoP` header, `InvalidProof` with more than one.
    def self.proof_header(headers : HTTP::Headers) : String?
      values = headers.get?(HEADER)
      return if values.nil? || values.empty?
      raise InvalidProof.new("The request carries more than one proof") if values.size > 1
      values.first
    end

    # The URL a request was sent to, as a proof's `htu` names it: `base_url` (the public address of the server,
    # e.g. `https://api.example.com`) and the request's path.
    def self.request_url(request : HTTP::Request, base_url : String) : String
      base_url.rstrip('/') + request.path
    end

    # The thumbprint of the key a token request's proof was signed with, which the issued tokens get bound to; nil
    # without a proof, unless `Configuration#require_dpop?`. A proof that fails a check is `Error` `invalid_dpop_proof`.
    def self.token_request_key(context : HTTP::Server::Context, configuration : Configuration = Authly.config) : String?
      key = request_key(context, configuration)
      raise Error.invalid_dpop_proof if key.nil? && configuration.require_dpop?
      key
    end

    # The thumbprint of the key the request's proof was signed with, nil without a proof. A proof that fails a check is
    # `Error` `invalid_dpop_proof`, one that lacks a current nonce `use_dpop_nonce`.
    def self.request_key(context : HTTP::Server::Context, configuration : Configuration = Authly.config) : String?
      proof = proof_header(context.request.headers) || return
      url = request_url(context.request, configuration.base_url)
      verify_proof(proof, context.request.method, url, configuration: configuration).jkt
    rescue e : NonceRequired
      Log.debug { "DPoP proof refused: #{e.message}" }
      raise Error.use_dpop_nonce
    rescue e : InvalidProof
      Log.debug { "DPoP proof refused: #{e.message}" }
      raise Error.invalid_dpop_proof
    end

    # A nonce for the client's next proof: the time it was made and an HMAC over it.
    def self.nonce(configuration : Configuration = Authly.config, now : Time = Time.utc) : String
      seconds = now.to_unix.to_s
      "#{seconds}.#{nonce_mac(seconds, configuration)}"
    end

    # Whether `nonce` was made with this server's secret within `Configuration#dpop_nonce_ttl`.
    def self.nonce_valid?(nonce : String, configuration : Configuration = Authly.config, now : Time = Time.utc) : Bool
      seconds, _, mac = nonce.partition('.')
      return false unless Crypto::Subtle.constant_time_compare(nonce_mac(seconds, configuration), mac)
      age = now.to_unix - (seconds.to_i64? || return false)
      -NONCE_SKEW.total_seconds <= age < configuration.dpop_nonce_ttl.total_seconds
    end

    # Gives the client a nonce for its next proof, in the answer's `DPoP-Nonce` header, when the server needs nonces. The
    # answer is not to be cached (section 8.2), unless a later handler says otherwise.
    def self.offer_nonce(context : HTTP::Server::Context, configuration : Configuration = Authly.config) : Nil
      return unless configuration.require_dpop_nonce?
      context.response.headers[NONCE_HEADER] = nonce(configuration)
      context.response.headers["Cache-Control"] = "no-store"
    end

    # Whether `value` can be a key's thumbprint: a SHA-256 digest in base64url, as `dpop_jkt` carries it.
    def self.thumbprint?(value : String) : Bool
      value.valid_encoding? && value.matches?(/\A[A-Za-z0-9_-]{43}\z/)
    end

    # The JWK thumbprint of `jwk` (RFC 7638, SHA-256, base64url): what `cnf.jkt` holds.
    def self.thumbprint(jwk : Hash(String, JSON::Any)) : String
      kty = jwk["kty"]?.try(&.as_s?) || raise InvalidProof.new("The jwk has no kty")
      members = THUMBPRINT_MEMBERS[kty]? || raise InvalidProof.new("The jwk has an unsupported kty")
      canonical = JSON.build do |json|
        json.object do
          members.each do |name|
            value = jwk[name]?.try(&.as_s?) || raise InvalidProof.new("The jwk has no #{name}")
            json.field name, value
          end
        end
      end
      base64url(Digest::SHA256.digest(canonical))
    end

    # The `ath` of a proof sent with `access_token`: its SHA-256 hash, base64url.
    def self.ath(access_token : String) : String
      base64url(Digest::SHA256.digest(access_token))
    end

    # `url` as `htu` is compared: scheme and host in lowercase, no default port, no query or fragment.
    def self.normalize_url(url : String) : String?
      uri = URI.parse(url)
      scheme = uri.scheme.try(&.downcase)
      host = uri.host.try(&.downcase)
      return if scheme.nil? || host.nil? || host.empty?
      port = uri.port
      port = nil if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
      path = uri.path.empty? ? "/" : uri.path
      "#{scheme}://#{host}#{port.try { |number| ":#{number}" }}#{path}"
    rescue URI::Error
      nil
    end

    private def self.unverified_header(proof : String) : Hash(String, JSON::Any)
      _payload, header = JWT.decode(proof, verify: false, validate: false)
      header
    rescue JWT::Error | JSON::ParseException | TypeCastError
      raise InvalidProof.new("The proof is not a JWT")
    end

    private def self.signing_key(header : Hash(String, JSON::Any), configuration : Configuration) : {JWT::Algorithm, Hash(String, JSON::Any)}
      raise InvalidProof.new("The typ is not #{TYP}") unless header["typ"]?.try(&.as_s?) == TYP
      alg = header["alg"]?.try(&.as_s?) || raise InvalidProof.new("The proof has no alg")
      raise InvalidProof.new("The alg is not accepted") unless configuration.dpop_signing_algorithms.includes?(alg)
      kty, crv = KEY_TYPES[alg]? || raise InvalidProof.new("The alg is not supported")
      jwk = header["jwk"]?.try(&.as_h?) || raise InvalidProof.new("The proof has no jwk")
      raise InvalidProof.new("The jwk is a private key") if PRIVATE_MEMBERS.any? { |name| jwk.has_key?(name) }
      raise InvalidProof.new("The jwk does not fit the alg") unless jwk["kty"]?.try(&.as_s?) == kty
      raise InvalidProof.new("The jwk does not fit the alg") if crv && jwk["crv"]?.try(&.as_s?) != crv
      algorithm = JWT::Algorithm.values.find { |candidate| candidate.jose_name == alg } || raise InvalidProof.new("The alg is not supported")
      {algorithm, jwk}
    end

    private def self.verified_claims(proof : String, jwk : Hash(String, JSON::Any), algorithm : JWT::Algorithm) : Hash(String, JSON::Any)
      key = JWT::JWKS::JWK.from_json(jwk.to_json).to_pem
      claims, _header = JWT.decode(proof, key, algorithm, validate: false)
      claims.as_h? || raise InvalidProof.new("The proof has no claims")
    rescue JWT::Error | JSON::ParseException | TypeCastError | OpenSSL::Error | ArgumentError
      raise InvalidProof.new("The proof's signature does not verify")
    end

    private def self.string_claim(claims : Hash(String, JSON::Any), name : String) : String
      value = claims[name]?.try(&.as_s?)
      raise InvalidProof.new("The proof has no #{name}") if value.nil? || value.empty?
      value
    end

    private def self.issued_at(claims : Hash(String, JSON::Any), configuration : Configuration, now : Time) : Time
      seconds = claims["iat"]?.try { |value| value.as_i64? || value.as_f?.try(&.to_i64) } || raise InvalidProof.new("The proof has no iat")
      iat = Time.unix(seconds)
      raise InvalidProof.new("The proof is too old or too new") if (now - iat).abs > configuration.dpop_proof_ttl
      iat
    end

    private def self.current_nonce!(claims : Hash(String, JSON::Any), configuration : Configuration, now : Time) : Nil
      return unless configuration.require_dpop_nonce?
      nonce = claims["nonce"]?.try(&.as_s?) || raise NonceRequired.new("The proof has no nonce")
      raise NonceRequired.new("The nonce is unknown or too old") unless nonce_valid?(nonce, configuration, now)
    end

    private def self.nonce_mac(seconds : String, configuration : Configuration) : String
      secret = configuration.dpop_nonce_secret.presence || configuration.secret_key
      key = OpenSSL::HMAC.digest(:sha256, secret, "authly-dpop-nonce")
      base64url(OpenSSL::HMAC.digest(:sha256, key, seconds))
    end

    # A `jti` is good once per key within the window a proof is accepted for (both sides of now).
    private def self.fresh!(jkt : String, jti : String, configuration : Configuration) : Nil
      key = "dpop:" + base64url(Digest::SHA256.digest("#{jkt}:#{jti}"))
      seen = configuration.dpop_replay_limiter.increment(key, configuration.dpop_proof_ttl * 2)
      raise InvalidProof.new("The proof was used before") unless seen == 1
    end

    private def self.base64url(bytes : Bytes) : String
      Base64.urlsafe_encode(bytes, padding: false)
    end
  end
end
