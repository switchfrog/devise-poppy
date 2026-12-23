# frozen_string_literal: true

require_relative "lib/devise_poppy/version"

Gem::Specification.new do |spec|
  spec.name = "devise-poppy"
  spec.version = DevisePoppy::VERSION
  spec.authors = ["Switchfrog"]
  spec.summary = "Poppy discovery and browser sign-in for AI agents in Rails with Devise"
  spec.description = "Serve /.well-known/poppy.json and OAuth protected resource metadata for the Personal Agent Protocol. Join an approved browser session through Devise and Warden."
  spec.homepage = "https://github.com/switchfrog/devise-poppy"
  spec.license = "MIT"
  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "documentation_uri" => "#{spec.homepage}#readme",
    "changelog_uri" => "#{spec.homepage}/releases",
    "source_code_uri" => "#{spec.homepage}/tree/v#{spec.version}",
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "rubygems_mfa_required" => "true",
    "keywords" => "rails, devise, warden, poppy, personal-agent-protocol, ai-agents, discovery, oauth"
  }
  spec.files = Dir.glob(["lib/**/*.rb", "README.md", "LICENSE"], base: __dir__)
  spec.required_ruby_version = ">= 3.2"
  spec.add_dependency "railties", ">= 7.2", "< 8.2"
  spec.add_dependency "devise", ">= 4.9.3", "< 6"
end
