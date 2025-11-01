# frozen_string_literal: true

require "uri"

module Passkeys
  class Configuration
    DEFAULT_ALGORITHMS = [-7, -257, -8].freeze
    ATTESTATION_PREFERENCES = %w[none direct indirect].freeze

    attr_accessor :rp_id,
                  :rp_name,
                  :timeout,
                  :challenge_bytes,
                  :algorithms,
                  :require_user_verification,
                  :allow_list_credentials,
                  :attestation_preference,
                  :replay_cache,
                  :credential_store,
                  :clock_skew_seconds

    attr_reader :expected_origins

    def initialize
      @rp_id = nil
      @rp_name = nil
      @expected_origins = []
      @timeout = 60_000
      @challenge_bytes = 32
      @algorithms = DEFAULT_ALGORITHMS.dup
      @require_user_verification = true
      @allow_list_credentials = false
      @attestation_preference = "none"
      @replay_cache = Passkeys::ReplayCaches::Memory.new
      @credential_store = Passkeys::Stores::Null.new
      @clock_skew_seconds = 10
    end

    def expected_origins=(origins)
      @expected_origins = Array(origins).compact.map do |origin|
        normalize_origin(origin)
      end
    end

    def validate!
      raise Errors::ConfigurationError, "rp_id required" if rp_id.to_s.strip.empty?
      raise Errors::ConfigurationError, "expected_origins required" if expected_origins.empty?

      expected_origins.each do |origin|
        validate_origin!(origin)
      end

      unless challenge_bytes.is_a?(Integer) && challenge_bytes.positive?
        raise Errors::ConfigurationError, "challenge_bytes must be positive integer"
      end

      unless timeout.is_a?(Integer) && timeout.positive?
        raise Errors::ConfigurationError, "timeout must be positive integer"
      end

      unless algorithms.is_a?(Array) && algorithms.all? { |alg| alg.is_a?(Integer) }
        raise Errors::ConfigurationError, "algorithms must be array of integers"
      end

      unless ATTESTATION_PREFERENCES.include?(attestation_preference)
        raise Errors::ConfigurationError, "attestation_preference must be one of #{ATTESTATION_PREFERENCES.join(", ")}"
      end

      unless replay_cache.respond_to?(:write) && replay_cache.respond_to?(:consume!)
        raise Errors::ConfigurationError, "replay_cache must respond to write and consume!"
      end

      unless credential_store.respond_to?(:find_by_id) &&
             credential_store.respond_to?(:list_for_user) &&
             credential_store.respond_to?(:create!) &&
             credential_store.respond_to?(:update_sign_count!)
        raise Errors::ConfigurationError, "credential_store must implement required interface"
      end

      unless clock_skew_seconds.is_a?(Integer) && clock_skew_seconds >= 0
        raise Errors::ConfigurationError, "clock_skew_seconds must be non-negative integer"
      end
    end

    private

    def normalize_origin(origin)
      return origin if origin.nil? || origin == ""

      uri = URI.parse(origin)
      raise Errors::ConfigurationError, "origin must include scheme" if uri.scheme.nil?
      raise Errors::ConfigurationError, "origin must include host" if uri.host.nil?

      normalized = "#{uri.scheme.downcase}://#{uri.host.downcase}"
      normalized += ":#{uri.port}" if uri.port && uri.port != uri.default_port
      normalized
    rescue URI::InvalidURIError => e
      raise Errors::ConfigurationError, "invalid origin #{origin.inspect}: #{e.message}"
    end

    def validate_origin!(origin)
      normalize_origin(origin)
    end
  end
end
