# frozen_string_literal: true

require "base64"

module Passkeys
  module Base64url
    module_function

    def encode(bytes)
      Base64.urlsafe_encode64(bytes, padding: false)
    end

    def decode(str)
      str = str.to_s
      padded = str + padding_for(str)
      Base64.urlsafe_decode64(padded)
    rescue ArgumentError
      raise Passkeys::Errors::InvalidClientData, "invalid base64url"
    end

    def padding_for(str)
      missing = (4 - str.bytesize % 4) % 4
      "=" * missing
    end
  end
end
