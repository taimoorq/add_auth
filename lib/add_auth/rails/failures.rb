# frozen_string_literal: true

module AddAuth
  module Rails
    # A handled failure is answered to the user by its controller or job. This
    # is the one place that also tells the operator: Rails' error reporter for
    # error trackers, and one log line. It passes the exception and AddAuth's
    # own context only, never parameters, identifiers or tokens.
    module Failures
      module_function

      def report(error, source:, **context)
        return error if error.instance_variable_get(:@add_auth_reported)
        error.instance_variable_set(:@add_auth_reported, true) unless error.frozen?
        ::Rails.error.report(error, handled: true, severity: :error, source: source, context: context)
        detail = error.is_a?(AddAuth::Error) ? ": #{error.message}" : ""
        ::Rails.logger&.error("[add_auth] #{source}: #{error.class}#{detail}")
        error
      end

      # Replaces a store or queue failure with AddAuth's own error. The original
      # is reported here, once. The replacement carries no cause, so nothing from
      # the store's message reaches a response or a second report. An AddAuth
      # error raised underneath keeps its own, more specific message.
      def replace(error, message, source:)
        raise error if error.is_a?(AddAuth::Error)
        report(error, source: source)
        replacement = AddAuth::Error.new(message)
        replacement.instance_variable_set(:@add_auth_reported, true)
        raise replacement, cause: nil
      end

      # rescue_from that tells the operator before the handler answers the user.
      module Reporting
        def self.included(base)
          base.extend(ClassMethods)
        end

        module ClassMethods
          def add_auth_rescue(*errors, with:)
            rescue_from(*errors) do |error|
              AddAuth::Rails::Failures.report(error, source: "add_auth.request", controller: self.class.name, action: action_name)
              send(with)
            end
          end
        end
      end
    end
  end
end
