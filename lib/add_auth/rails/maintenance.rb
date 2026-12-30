# frozen_string_literal: true

require "add_auth/core/maintenance"
require "add_auth/rails/stores/maintenance"
require "add_auth/rails/stores/address_claims"

module AddAuth
  module Rails
    # One bounded delivery-recovery and retention pass over the AddAuth tables
    # this host has. The add_auth:deliver_pending task and AddAuth::MaintenanceJob
    # both run it, so a scheduler can use a command or a job.
    module Maintenance
      MODELS = {session: "Session", external_transaction: "AddAuthExternalTransaction",
                mobile_handoff: "AddAuthMobileHandoff", ceremony: "AddAuthCeremony", email: "AddAuthSignInToken",
                notification: "AddAuthSecurityEvent", account: "AddAuthAccountToken"}.freeze
      JOBS = {email: "AddAuth::EmailDeliveryJob", notification: "AddAuth::SecurityNotificationJob",
              account: "AddAuth::AccountDeliveryJob"}.freeze

      module_function

      def call
        counts = nil
        ActiveSupport::Notifications.instrument("maintenance.add_auth") do |payload|
          counts = Core::Maintenance.new(stores: stores, options: AddAuth.configuration.maintenance, enqueue: method(:enqueue)).call
          payload.merge!(counts)
          Runtime.record_maintenance
        end
        counts
      end

      def stores
        found = MODELS.filter_map do |kind, name|
          next if kind == :session && !AddAuth.configuration.session.enabled
          model = model(name)
          [kind, Stores::Maintenance.new(model: model, kind: kind)] if model
        end.to_h
        claims, proofs = model("AddAuthAddressClaim"), model("AddAuthAccountToken")
        found[:address_claim] = Stores::AddressClaims.new(address_model: claims, token_model: proofs) if claims && proofs
        found
      end

      def model(name)
        model = Object.const_get(name) if Object.const_defined?(name)
        model if model&.table_exists?
      end

      def enqueue(kind, id)
        raise AddAuth::Error, "maintenance enqueue failed" unless JOBS.fetch(kind).constantize.perform_later(id)
      end
    end
  end
end
