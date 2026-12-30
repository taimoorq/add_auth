# frozen_string_literal: true

module AddAuth
  module Rails
    module ProviderLibraries
      # A transaction AddAuth started always has the session that began it, and
      # the provider library takes the expected nonce from that session. A nonce
      # in the callback request comes from whoever sent the request, so it is
      # never part of such a transaction. Both correlation middlewares ask here
      # and refuse before the library runs; the library still verifies the nonce.
      module CallbackParameters
        def self.caller_nonce?(request)
          request.params.key?("nonce")
        end
      end
    end
  end
end
