# frozen_string_literal: true

require "openssl"

module Passkeys
  module Support
    module DigestUtil
      module_function

      def sha256(data)
        OpenSSL::Digest::SHA256.digest(data)
      end
    end
  end
end
