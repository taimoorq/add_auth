# frozen_string_literal: true

require "rails/generators"
require "generators/add_auth/primary_key"
require "generators/add_auth/feature_configuration"
require "rails/generators/active_record"

module AddAuth
  module Generators
    class PasskeysGenerator < ::Rails::Generators::Base
      include ::Rails::Generators::Migration
      include PrimaryKey
      include FeatureConfiguration

      source_root File.expand_path("templates", __dir__)
      # Passkey recovery and email reauthentication use email proof, and the
      # same setting offers email sign-in. The effect is stated and optional.
      class_option :email_link, type: :boolean, default: true, desc: "Enable email sign-in, which email recovery and reauthentication depend on"
      def self.next_migration_number(dirname) = ::ActiveRecord::Generators::Base.next_migration_number(dirname)

      def dependencies
        invoke "add_auth:step_up", [], email_link: options[:email_link]
        invoke "add_auth:notifications"
      end

      def persistence
        unless Dir[File.join(destination_root, "db/migrate/*_add_add_auth_passkeys.rb")].any?
          migration_template "add_add_auth_passkeys.rb.tt", "db/migrate/add_add_auth_passkeys.rb"
        end
        %w[credential ceremony].each { |name| copy_file "add_auth_#{name}.rb", "app/models/add_auth_#{name}.rb", skip: true }
      end

      def wiring
        unless File.read(File.join(destination_root, "config/routes.rb")).include?("# AddAuth passkeys")
          route <<~ROUTES
            # AddAuth passkeys
            get "add_auth/passkey.js", to: "add_auth/assets#passkey"
            get "add_auth/codec.js", to: "add_auth/assets#codec"
            get "passkeys", to: "add_auth/passkeys#index"
            post "passkeys/options", to: "add_auth/passkeys#registration_options"
            post "passkeys", to: "add_auth/passkeys#register"
            post "passkeys/sign-in/options", to: "add_auth/passkeys#authentication_options"
            post "passkeys/sign-in", to: "add_auth/passkeys#authenticate"
            post "passkeys/cancel", to: "add_auth/passkeys#cancel"
            post "passkeys/policy", to: "add_auth/passkeys#change_policy"
            patch "passkeys/:id", to: "add_auth/passkeys#rename"
            delete "passkeys/:id", to: "add_auth/passkeys#remove"
            post "reauthenticate/passkey/options", to: "add_auth/passkeys#reauthentication_options"
            post "reauthenticate/passkey", to: "add_auth/passkeys#reauthenticate"
            get "recover", to: "add_auth/recoveries#new"
            post "recover/email", to: "add_auth/recoveries#request_link"
            get "recover/check-email", to: "add_auth/recoveries#check_email"
            get "recover/link", to: "add_auth/recoveries#link"
            post "recover/link", to: "add_auth/recoveries#confirm"
          ROUTES
        end
        enable_feature(:passkeys)
        if options[:email_link]
          say "Passkey recovery uses email proof, so email-link sign-in is now enabled too. Run again with --no-email-link to leave config.email_link.enabled as it is; email recovery and email reauthentication stay unavailable while it is false."
        else
          say "Email-link sign-in was left as configured. Email recovery and email reauthentication stay unavailable while config.email_link.enabled is false."
        end
        say "Review and migrate before enabling traffic. Configure RP/origins, trusted recovery and notifications; run add_auth:doctor."
      end
    end
  end
end
