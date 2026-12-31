#!/usr/bin/env bash
# Checks the default bundle and every matrix bundle for known-vulnerable
# dependencies. Used by the pull-request audit and by the weekly run.
set -euo pipefail

gem install bundler-audit
bundler-audit check --update
for rails in 8_0 8_1; do
  for profile in rails devise_rails providers_rails; do
    BUNDLE_GEMFILE="gemfiles/${profile}_${rails}.gemfile" bundle install
    bundler-audit check --gemfile-lock "gemfiles/${profile}_${rails}.gemfile.lock"
  done
done
