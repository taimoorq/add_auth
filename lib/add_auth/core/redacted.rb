# frozen_string_literal: true

module AddAuth
  module Core
    # Objects that carry a secret include this so that no implicit rendering
    # prints it. Interpolation, inspect, pp and JSON encoding all give the same
    # filtered label; the secret is reachable only through its own reader.
    module Redacted
      def inspect = "#<#{self.class.name} [FILTERED]>"

      def to_s = inspect

      def pretty_print(printer) = printer.text(inspect)

      def as_json(*) = inspect
    end
  end
end
