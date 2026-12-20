#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"

name, summary = ARGV
abort "usage: scaffold.rb GEM_NAME \"summary\"" unless name && summary
abort "gem name must be snake_case" unless name.match?(/\A[a-z][a-z0-9_]*\z/)

mod = name.split("_").map(&:capitalize).join
abort "#{name}/ already exists" if Dir.exist?(name)

files = {
  "#{name}.gemspec" => <<~RUBY,
    require_relative "lib/#{name}/version"

    Gem::Specification.new do |spec|
      spec.name          = "#{name}"
      spec.version       = #{mod}::VERSION
      spec.summary       = "#{summary}"
      spec.authors       = ["TODO"]
      spec.email         = ["TODO"]
      spec.homepage      = "TODO"
      spec.license       = "MIT"
      spec.required_ruby_version = ">= 3.1"
      spec.files         = Dir["lib/**/*.rb"]
      spec.require_paths = ["lib"]
    end
  RUBY
  "Gemfile" => <<~RUBY,
    source "https://rubygems.org"
    gemspec
    gem "rspec", "~> 3.13"
    gem "rubocop", "~> 1.69", require: false
  RUBY
  "lib/#{name}.rb" => <<~RUBY,
    require_relative "#{name}/version"

    module #{mod}
    end
  RUBY
  "lib/#{name}/version.rb" => "module #{mod}\n  VERSION = \"0.1.0\"\nend\n",
  "spec/spec_helper.rb" => "require \"#{name}\"\n",
  "spec/#{name}_spec.rb" => <<~RUBY,
    require "spec_helper"

    RSpec.describe #{mod} do
      it "has a version number" do
        expect(#{mod}::VERSION).not_to be_nil
      end
    end
  RUBY
  ".rubocop.yml" => "AllCops:\n  NewCops: enable\n  TargetRubyVersion: 3.1\n",
  ".github/workflows/ci.yml" => <<~YAML
    name: CI
    on: [push, pull_request]
    jobs:
      test:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: ruby/setup-ruby@v1
            with:
              ruby-version: "3.3"
              bundler-cache: true
          - run: bundle exec rspec
          - run: bundle exec rubocop
  YAML
}

files.each do |path, body|
  full = File.join(name, path)
  FileUtils.mkdir_p(File.dirname(full))
  File.write(full, body)
  puts "create #{full}"
end
