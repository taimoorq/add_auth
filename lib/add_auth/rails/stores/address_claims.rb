# frozen_string_literal: true

module AddAuth
  module Rails
    module Stores
      # A pending address change holds its claim only while a live confirmation
      # proof for the same account and address exists. This is the one place
      # that says which claims are no longer held.
      class AddressClaims
        def initialize(address_model:, token_model:)
          unless address_model.connection_pool.equal?(token_model.connection_pool)
            raise ArgumentError, "address claims and account proofs must share one connection pool"
          end
          @addresses, @tokens = address_model, token_model
        end

        def release_stale(digest:, now:)
          stale(now).where(digest: digest).delete_all
        end

        # The maintenance port. The predicate is repeated at deletion, so a
        # proof issued after selection keeps its claim.
        def purge_expired(before:, now:, limit:)
          scope = stale(before)
          scope.where(id: scope.order(:id).limit(limit).pluck(:id)).delete_all
        end

        private

        def stale(now)
          claims, tokens = @addresses.quoted_table_name, @tokens.quoted_table_name
          live = @tokens.where(purpose: "confirm", consumed_at: nil, revoked_at: nil).where("#{tokens}.expires_at > ?", now)
            .where("#{tokens}.user_id = #{claims}.user_id AND #{tokens}.address_digest = #{claims}.digest")
          @addresses.where(state: "pending").where("NOT EXISTS (#{live.select("1").to_sql})")
        end
      end
    end
  end
end
