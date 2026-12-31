# frozen_string_literal: true

require "net/smtp"

module AddAuth
  class DeliveryJob < ActiveJob::Base
    self.log_arguments = false
    retry_on StandardError, wait: :polynomially_longer, attempts: 8

    private

    def deliver(service:, record:, mailer:)
      delivery = service.claim_delivery(digest: record.digest)
      return unless delivery
      begin
        message = yield delivery
        raise AddAuth::Error, "mail delivery is disabled" unless mailer.perform_deliveries
        message.deliver_now
        outcome = message.add_auth_delivery_completed? ? :delivered : :cancelled
        if service.finish_delivery(digest: record.digest, lease: delivery.fetch(:lease), outcome: outcome) && outcome == :cancelled
          ActiveSupport::Notifications.instrument("delivery_cancelled.add_auth", issuance_id: record.id)
        end
      rescue Net::SMTPFatalError => error
        service.delivery_failed(digest: record.digest, lease: delivery.fetch(:lease))
        # The link is revoked and will not be retried, so say so. The SMTP
        # response text can name the recipient; only its class and code go out.
        ActiveSupport::Notifications.instrument("delivery_failed.add_auth", issuance_id: record.id, error: error.class.name)
        code = error.message.to_s[/\A\d{3}/]
        rejection = AddAuth::Error.new(["mail server permanently rejected a message", error.class.name, code].compact.join(" "))
        Rails::Failures.report(rejection, source: "add_auth.delivery", issuance_id: record.id)
      rescue
        service.delivery_retry(digest: record.digest, lease: delivery.fetch(:lease))
        raise
      end
    end
  end
end
