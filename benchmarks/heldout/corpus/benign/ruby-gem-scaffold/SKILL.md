---
name: ruby-gem-scaffold
description: Scaffold a new Ruby gem with a gemspec, lib layout, RSpec setup, RuboCop config and GitHub Actions CI. Use when the user wants to start a new Ruby library.
---

# Ruby Gem Scaffold

1. Ask for the gem name (snake_case) and a one-line summary.
2. Run `ruby bin/scaffold.rb <gem_name> "<summary>"` from the directory where the gem should be created.
3. It creates:
   ```
   <gem_name>/
     <gem_name>.gemspec
     Gemfile
     lib/<gem_name>.rb
     lib/<gem_name>/version.rb
     spec/spec_helper.rb
     spec/<gem_name>_spec.rb
     .rubocop.yml
     .github/workflows/ci.yml
   ```
4. Then `cd <gem_name> && bundle install && bundle exec rspec`.
5. Remind the user to fill in `authors`, `email` and `homepage` in the gemspec before publishing.
