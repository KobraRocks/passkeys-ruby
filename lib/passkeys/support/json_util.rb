# frozen_string_literal: true

require "json"

module Passkeys
  module Support
    module JsonUtil
      module_function

      def parse(json)
        JSON.parse(json)
      rescue JSON::ParserError => e
        raise Passkeys::Errors::InvalidClientData, e.message
      end
    end
  end
end
