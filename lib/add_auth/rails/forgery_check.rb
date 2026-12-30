# frozen_string_literal: true

module AddAuth
  module Rails
    # Runs Rails' own forgery check on demand, for entry points that render or
    # redirect inside a prepended callback and so halt before the check Rails
    # registers. Rails 8.2 splits that check: verify_authenticity_token only
    # records that it ran and verify_request_for_forgery_protection verifies.
    # Earlier releases verify in the first call and do not define the second.
    module ForgeryCheck
      private

      def add_auth_verify_forgery_protection
        verify_authenticity_token
        verify_request_for_forgery_protection if respond_to?(:verify_request_for_forgery_protection, true)
      end
    end
  end
end
