# frozen_string_literal: true

require_relative "lib/passkeys/version"

Gem::Specification.new do |spec|
  spec.name          = "passkeys"
  spec.version       = Passkeys::VERSION
  spec.authors       = ["Passkeys Maintainers"]
  spec.email         = []

  spec.summary       = "Server-side WebAuthn verification for passkeys."
  spec.description   = "Pure Ruby, stdlib-only WebAuthn verifier covering registration and authentication flows for platform passkeys."
  spec.homepage      = "https://github.com/kobrarocks/passkeys"
  spec.license       = "MIT"

  spec.required_ruby_version = ">= 3.1"

  spec.files = Dir.glob("lib/**/*").select { |path| File.file?(path) }
  spec.files += Dir.glob("test/**/*").select { |path| File.file?(path) }
  spec.files += %w[README.md SPEC.md]

  spec.metadata["source_code_uri"] = spec.homepage

  spec.require_paths = ["lib"]
end
