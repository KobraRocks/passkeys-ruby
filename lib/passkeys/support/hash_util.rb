# frozen_string_literal: true

module Passkeys
  module Support
    module HashUtil
      module_function

      def symbolize_keys(hash)
        hash.each_with_object({}) do |(key, value), result|
          sym_key = key.respond_to?(:to_sym) ? key.to_sym : key
          result[sym_key] = value
        end
      end

      def deep_symbolize(obj)
        case obj
        when Hash
          symbolize_keys(obj).transform_values { |v| deep_symbolize(v) }
        when Array
          obj.map { |v| deep_symbolize(v) }
        else
          obj
        end
      end

      def compact_hash(hash)
        hash.each_with_object({}) do |(key, value), result|
          next if value.nil?

          result[key] = value
        end
      end
    end
  end
end
