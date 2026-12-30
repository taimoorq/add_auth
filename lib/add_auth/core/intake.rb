# frozen_string_literal: true

require "add_auth/core/rate_limit"

module AddAuth
  module Core
    class Intake
      # The one list of actions a challenge can guard.
      CHALLENGE_ACTIONS = %i[sign_in email_link reauthenticate passkey_enrollment register account_request provider].freeze

      # Actions are compared as symbols. A list of strings, such as one read from
      # ENV or YAML, would otherwise match nothing and switch the challenge off
      # without a word, so names are converted and unknown ones are refused.
      def self.challenge_actions(actions)
        raise ArgumentError, "challenge_on must be a list of actions" unless actions.is_a?(Array) || actions.is_a?(Set)
        names = actions.map { |action| action.is_a?(String) ? action.to_sym : action }
        unknown = names - CHALLENGE_ACTIONS
        unless unknown.empty?
          raise ArgumentError, "unknown challenge_on action #{unknown.map(&:inspect).join(", ")}; available: #{CHALLENGE_ACTIONS.join(", ")}"
        end
        names.uniq.freeze
      end

      def initialize(digest:, normalizer:, limiter:, challenge:, challenge_on:, challenge_when_unavailable: :closed,
        on_challenge_unavailable: nil)
        @digest, @normalizer, @limiter = digest, normalizer, limiter
        @challenge, @challenge_on = challenge, self.class.challenge_actions(challenge_on)
        @challenge_when_unavailable = challenge_when_unavailable.to_sym
        unless %i[closed open].include?(@challenge_when_unavailable)
          raise ArgumentError, "challenge_when_unavailable must be :closed or :open"
        end
        @on_challenge_unavailable = on_challenge_unavailable
      end

      # An exhausted IP budget stops before the identifier budget, and the
      # identifier is charged only after any configured challenge passes, so
      # other clients cannot spend a target's budget (plan section 18, A4).
      def call(identifier:, ip:, action:, challenge_token: nil)
        value = (identifier.is_a?(String) && identifier.valid_encoding? && identifier.bytesize.between?(1, 254)) ? @normalizer.call(identifier) : ""
        value = "" unless value.is_a?(String) && value.valid_encoding? && value.bytesize.between?(1, 254)
        return :rate_limited unless ip_budget?(ip, action)
        return :invalid_credentials if value.to_s.empty?
        rejection = verify_challenge(ip: ip, action: action, challenge_token: challenge_token)
        return rejection if rejection
        return :rate_limited unless @limiter.call(key: @digest.digest("identifier:#{value}:#{action}"), limit: 5)
        value
      end

      # budget separates an IP counter from the challenge action, so a
      # background request cannot spend the budget of an interactive form.
      def anonymous(ip:, action:, challenge_token: nil, budget: action)
        return :rate_limited unless ip_budget?(ip, budget)
        verify_challenge(ip: ip, action: action, challenge_token: challenge_token) || true
      end

      # A signed-in action that sends mail or reserves something. One budget per
      # client network and one per account, so neither many accounts behind one
      # client nor one account behind many clients earns more.
      def account(ip:, account_id:, action:)
        return :rate_limited unless ip_budget?(ip, action)
        return :rate_limited unless @limiter.call(key: @digest.digest("account:#{account_id}:#{action}"), limit: 5)
        true
      end

      # Counted per IPv4 address or IPv6 /64, so rotating addresses inside one
      # prefix does not earn a new budget. The challenge still sees the address.
      private def ip_budget?(ip, budget)
        @limiter.call(key: @digest.digest("ip:#{RateLimit.network(ip)}:#{budget}"), limit: 30)
      end

      private def verify_challenge(ip:, action:, challenge_token:)
        if @challenge_on.include?(action)
          result = @challenge.verify(token: challenge_token, remote_ip: ip, action: action)
          if result.unavailable?
            return :challenge_unavailable if @challenge_when_unavailable == :closed
            @on_challenge_unavailable&.call(action: action)
          elsif result.rejected?
            return :challenge_rejected
          end
        end
        nil
      end

      def self.email_available?(config) = config.session.enabled && config.email_link.enabled

      # no-referrer form navigation may send null; this is never a substitute
      # for the adapter's mandatory session-bound CSRF-token verification.
      def self.origin_allowed?(origin:, base_url:)
        origin.nil? || origin == "null" || origin == base_url
      end

      def self.revoke_after_change?(changes)
        (changes.keys.map(&:to_s) & %w[password_digest email_address confirmed_at locked_at disabled_at deleted_at add_auth_authority add_auth_manual_lock]).any?
      end

      def self.notification_after_change(changes)
        return :password_changed if changes.key?("password_digest")
        :email_changed if changes.key?("email_address")
      end
    end
  end
end
