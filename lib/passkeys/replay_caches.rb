# frozen_string_literal: true

require "thread"

module Passkeys
  module ReplayCaches
    class Memory
      Entry = Struct.new(:expires_at)

      def initialize
        @mutex = Mutex.new
        @entries = {}
      end

      def write(challenge, expires_at:)
        raise ArgumentError, "challenge required" if challenge.nil? || challenge.empty?
        raise ArgumentError, "expires_at required" unless expires_at

        @mutex.synchronize do
          sweep(expired_before: Time.now)
          @entries[challenge] = Entry.new(expires_at)
        end
        true
      end

      def consume!(challenge, now: Time.now)
        entry = nil
        @mutex.synchronize do
          entry = @entries.delete(challenge)
        end

        raise Passkeys::Errors::BadChallenge, "challenge not found" unless entry
        if entry.expires_at < now
          raise Passkeys::Errors::RequestTimeout, "challenge expired"
        end
        true
      end

      private

      def sweep(expired_before:)
        @entries.delete_if { |_challenge, entry| entry.expires_at < expired_before }
      end
    end
  end
end
