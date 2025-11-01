# frozen_string_literal: true

module Passkeys
  module Stores
    module CredentialStore
      def find_by_id(_credential_id_bytes)
        raise NotImplementedError
      end

      def list_for_user(_user_id_bytes)
        raise NotImplementedError
      end

      def create!(_record_hash)
        raise NotImplementedError
      end

      def update_sign_count!(_credential_id_bytes, _new_count)
        raise NotImplementedError
      end
    end

    class Null
      include CredentialStore

      def find_by_id(_credential_id_bytes)
        raise Passkeys::Errors::ConfigurationError, "configure credential_store"
      end

      def list_for_user(_user_id_bytes)
        raise Passkeys::Errors::ConfigurationError, "configure credential_store"
      end

      def create!(_record_hash)
        raise Passkeys::Errors::ConfigurationError, "configure credential_store"
      end

      def update_sign_count!(_credential_id_bytes, _new_count)
        raise Passkeys::Errors::ConfigurationError, "configure credential_store"
      end
    end
  end
end
