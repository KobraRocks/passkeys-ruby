# frozen_string_literal: true

module Passkeys
  class ClientData
    attr_reader :raw_json, :type, :challenge, :origin, :token_binding, :hash

    def self.parse(input)
      raw_candidate = stringify_input(input)
      data = parse_json(raw_candidate)
      new(raw_json: raw_candidate, data: data)
    rescue Passkeys::Errors::InvalidClientData
      raw_json = Passkeys::Base64url.decode(input)
      data = parse_json(raw_json)
      new(raw_json: raw_json, data: data)
    end

    def self.stringify_input(input)
      case input
      when String
        input.dup.force_encoding(::Encoding::UTF_8)
      else
        raise Passkeys::Errors::InvalidClientData, "clientDataJSON must be string"
      end
    end

    def self.parse_json(raw)
      Support::JsonUtil.parse(raw)
    end

    def initialize(raw_json:, data:)
      @raw_json = raw_json.dup.force_encoding(::Encoding::BINARY)
      @type = data["type"]
      @challenge = decode_challenge(data["challenge"])
      @origin = data["origin"]
      @token_binding = data["tokenBinding"]
      @hash = Support::DigestUtil.sha256(@raw_json)
    end

    def decode_challenge(encoded)
      Passkeys::Base64url.decode(encoded)
    rescue Passkeys::Errors::InvalidClientData
      raise Passkeys::Errors::InvalidClientData, "invalid challenge"
    end
  end
end
