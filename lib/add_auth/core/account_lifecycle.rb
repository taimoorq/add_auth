# frozen_string_literal: true

require "add_auth/core/redacted"
require "json"
require "securerandom"

module AddAuth
  module Core
    class AccountLifecycle
      include Delivery

      PURPOSES = %w[confirm reset_password unlock].freeze
      TOKEN = /\Aac1:[A-Za-z0-9_-]{43}\z/
      SECURITY_ATTRIBUTES = %w[id email email_address password password_confirmation password_digest encrypted_password
        confirmed_at unconfirmed_email locked_at disabled_at deleted_at failed_attempts confirmation_token
        reset_password_token unlock_token authentication_token].freeze
      class Conflict < StandardError; end
      class InvalidPassword < StandardError; end
      class DeletionRejected < StandardError; end
      class RegistrationRejected < StandardError; end

      class NewAccount
        attr_reader :user, :user_id
        def initialize(user:)
          @user, @user_id = user, user.id
          freeze
        end
        private_class_method :new
        include AddAuth::Core::Redacted
      end

      def self.validate_host_write!(changes:, enabled:)
        if enabled && (changes.keys.map(&:to_s) & %w[email_address unconfirmed_email]).any?
          raise AddAuth::Error, "change account email through the account lifecycle command"
        end
      end

      def initialize(store:, digest:, delivery_cipher:, policy:, password_policy:, trusted_address:, clock: Time, random: SecureRandom,
        lifetime: 3600, notify: ->(**) {}, sessions: nil, step_up_policy: nil, profile_attributes: ->(_profile) { {} }, deletion_allowed: ->(_user) { true }, external_identities: nil,
        external_bindings: nil)
        raise ArgumentError, "proof lifetime must be between 60 and 86400 seconds" unless lifetime.is_a?(Numeric) && lifetime.between?(60, 86_400)
        @store, @digest, @cipher, @policy, @password_policy, @trusted_address = store, digest, delivery_cipher, policy, password_policy, trusted_address
        @clock, @random, @lifetime, @notify = clock, random, lifetime, notify
        @sessions, @step_up_policy = sessions, step_up_policy
        @profile_attributes = profile_attributes
        @deletion_allowed = deletion_allowed
        @external_identities = external_identities
        @external_bindings = external_bindings
      end

      def register(identifier:, password:, profile: {}, replacing: nil, user_agent: nil, ip_address: nil, remember: false)
        return failure unless valid_new_password?(password)
        register_account(identifier: identifier, password: password, profile: profile,
          immediate: !@policy.confirmation_required?, replacing: replacing,
          session_hints: {user_agent: user_agent, ip_address: ip_address, remember: remember})
      end

      # Generic non-grant result mapping; never authenticate a duplicate result.
      def registration_next_path
        @policy.confirmation_required? ? "/account/check-email" : "/sign-in"
      end

      def registration_instructions
        @policy.confirmation_required? ? "We’ll email you a link to confirm your address before you sign in." :
          "Create your account and sign in right away. Your email address stays unverified until you confirm it."
      end

      def register_external(identifier:, evidence:, profile: {})
        return failure unless @external_identities
        external = @external_identities.call
        register_account(identifier: identifier, password: nil, profile: profile) do |user|
          external.bind_new_account_in_transaction(registration: NewAccount.send(:new, user: user), evidence: evidence)
        end
      rescue ExternalIdentities::EnrollmentRejected
        failure
      end

      def issue(identifier:, purpose:, request_id: @random.uuid)
        return failure unless PURPOSES.include?(purpose.to_s)
        email = normalize(identifier)
        return accepted unless email
        @store.with_user(identifier: email) do |user|
          next if @store.issued?(request_id: request_id)
          next unless @policy.allowed?(user, purpose: purpose)
          recipient = recipient_for(user, purpose.to_s)
          next unless recipient
          hold_pending_address(user) if purpose.to_s == "confirm"
          issue_in_transaction(user: user, purpose: purpose.to_s, recipient: recipient, request_id: request_id)
        end
        accepted
      rescue Conflict
        # The pending address now belongs to another account. Same answer, no mail.
        accepted
      end

      # A confirm preview's credential lists the provider configurations whose
      # bindings the address owner must explicitly keep (see #consume).
      def preview(token:, purpose:)
        return failure unless token.is_a?(String) && TOKEN.match?(token) && PURPOSES.include?(purpose.to_s)
        user, record = @store.inspect_token(digest: @digest.digest(token))
        reason = rejection(user, record, purpose: purpose.to_s)
        return Result.failure(reason: reason) if reason
        Result.success(user: user, strategy: purpose.to_sym, credential: (unadopted_providers(user) if purpose.to_s == "confirm"))
      end

      # Whether the page for this proof has to ask for the account's password.
      def password_proof_required?(user:, purpose:)
        purpose.to_s == "confirm" && !user.confirmed_at && @policy.password_account?(user)
      end

      # The first address an account proves is the address owner's adoption
      # decision for every credential made before then, whether the address is
      # the registered one or a pending change. Whoever registered chose the
      # password, so the confirmer proves it with current_password or replaces
      # it with password, which also ends every session and removes passkeys
      # and provider bindings added before now. For an account with no
      # password, only an explicit keep_providers: true preserves its provider
      # bindings; any other confirmation revokes them in the same transaction
      # (canonical plan section 18, A1).
      def consume(token:, purpose:, password: nil, current_password: nil, keep_providers: false)
        return failure unless token.is_a?(String) && TOKEN.match?(token) && PURPOSES.include?(purpose.to_s)
        @store.with_token(digest: @digest.digest(token)) do |user, record|
          reason = rejection(user, record, purpose: purpose.to_s)
          next Result.failure(reason: reason) if reason
          now = @clock.now
          case purpose.to_s
          when "confirm"
            adoption = adopt_password(user, current_password: current_password, password: password) unless user.confirmed_at
            next failure if adoption == false
            replace_unproved_password(user, password: password, at: now) if adoption == :replaced
            pending = user.unconfirmed_email
            if pending && !pending.empty?
              old_address = user.email_address
              @store.promote_address(user: user, digest: address_digest(pending))
              @store.update_account(user: user, email_address: pending, unconfirmed_email: nil, confirmed_at: now)
              @store.revoke_authority(user: user, at: now)
              @notify.call(user: user, kind: :email_changed, at: now, recipient: old_address)
              @notify.call(user: user, kind: :email_changed, at: now, recipient: pending)
            else
              if adoption != :replaced && keep_providers != true && unadopted_providers(user).any?
                @external_bindings.revoke_all_in_transaction(user_id: user.id, at: now)
              end
              @store.update_account(user: user, confirmed_at: now)
              provision_account(user)
            end
          when "reset_password"
            next failure unless valid_new_password?(password)
            if user.confirmed_at
              @store.replace_password(user: user, password: password)
              clear_password_lock(user)
              @store.revoke_authority(user: user, at: now)
              @notify.call(user: user, kind: :password_changed, at: now)
            else
              replace_unproved_password(user, password: password, at: now)
            end
          when "unlock"
            @store.update_account(user: user, locked_at: nil, add_auth_locked_until: nil, failed_attempts: 0)
          end
          @store.consume(record: record, at: now)
          Result.success(user: user, strategy: purpose.to_sym)
        end
      rescue Conflict, InvalidPassword
        failure
      end

      def change_email(user:, session:, identifier:)
        email = normalize(identifier)
        return failure unless email
        with_account_change(user: user, session: session, purpose: :change_email) do |account|
          if email == normalize(account.email_address)
            # Entering the current address withdraws a pending change.
            unless account.unconfirmed_email.to_s.empty?
              @store.release_address(user: account, state: "pending")
              @store.update_account(user: account, unconfirmed_email: nil)
            end
            next accepted
          end
          @store.claim_address(user: account, digest: address_digest(email), address: email, state: "pending", now: @clock.now)
          @store.update_account(user: account, unconfirmed_email: email)
          issue_in_transaction(user: account, purpose: "confirm", recipient: email)
          accepted
        end
      rescue Conflict
        # A taken address gets the answer a free one gets, and no mail: a signed-in
        # user learns no more about other accounts than a visitor does.
        accepted
      end

      def change_password(user:, session:, password:)
        return failure unless valid_new_password?(password)
        with_account_change(user: user, session: session, purpose: :change_password) do |account|
          @store.replace_password(user: account, password: password)
          @store.revoke_authority(user: account, at: @clock.now)
          @notify.call(user: account, kind: :password_changed, at: @clock.now)
          accepted
        end
      rescue InvalidPassword
        failure
      end

      def valid_new_password?(password)
        password.is_a?(String) && password.valid_encoding? && !password.include?("\0") && password.bytesize.between?(1, 1024) && @password_policy.call(password) == true
      end

      def delete_account(user:, session:)
        with_account_change(user: user, session: session, purpose: :delete_account) do |account|
          next failure unless @deletion_allowed.call(account) == true
          @store.revoke_authority(user: account, at: @clock.now)
          @store.delete_account(user: account)
          accepted
        end
      rescue DeletionRejected
        failure
      end

      # The password lifecycle already owns the account transaction and lock.
      def issue_unlock_in_transaction(user:)
        return unless @policy.allowed?(user, purpose: :unlock)
        recipient = recipient_for(user, "unlock")
        issue_in_transaction(user: user, purpose: "unlock", recipient: recipient) if recipient
      end

      private

      def register_account(identifier:, password:, profile:, immediate: false, replacing: nil, session_hints: {})
        email = normalize(identifier)
        return failure unless email && profile.is_a?(Hash) && profile.length <= 20
        attributes = @profile_attributes.call(profile)
        profile_valid = attributes.is_a?(Hash) && attributes.keys.all? { |name| (name.is_a?(String) || name.is_a?(Symbol)) && !SECURITY_ATTRIBUTES.include?(name.to_s) && !name.to_s.start_with?("add_auth_") }
        raise AddAuth::Error, "registration profile must contain host profile fields only" unless profile_valid
        registered = nil
        outcome = @store.create_account(email: email, password: password, profile: attributes, replacing: replacing) do |user|
          raise Conflict unless @policy.allowed?(user, purpose: :confirm)
          yield user if block_given?
          @store.claim_address(user: user, digest: address_digest(email), address: email, state: "current", now: @clock.now)
          if immediate
            raise AddAuth::Error, "optional confirmation requires sessions and the provisioning migration" unless @sessions && user.respond_to?(:add_auth_provisioned_at)
            raise RegistrationRejected unless @policy.allowed?(user)
            password_version = user.password_digest
            provision_account(user)
            unless user.email_address == email && user.password_digest == password_version && !user.confirmed_at && user.unconfirmed_email.to_s.empty?
              raise RegistrationRejected
            end
            grant = nil
            @store.finalize_session(user: user) do |writer|
              grant = @sessions.create_in_transaction(user: user, method: :password, persist: writer, replacing: replacing, **session_hints)
              raise RegistrationRejected unless grant
              grant.session
            end
            registered = Result.success(user: user, strategy: :password, session: grant.session, grant: grant)
          else
            issue_in_transaction(user: user, purpose: "confirm", recipient: email)
          end
        end
        return failure if outcome == :invalid
        (outcome == :created && registered) || accepted
      rescue RegistrationRejected
        failure
      end

      # A proved reset ends brute-force lockout, never a manual lock.
      def clear_password_lock(user)
        attempts = user.respond_to?(:failed_attempts) ? user.failed_attempts.to_i : 0
        return if user.add_auth_manual_lock || (!user.locked_at && attempts.zero?)
        @store.update_account(user: user, locked_at: nil, add_auth_locked_until: nil, failed_attempts: 0)
      end

      def unadopted_providers(user)
        return [].freeze unless @external_bindings && user && !user.confirmed_at
        @external_bindings.provider_ids(user_id: user.id)
      end

      def provision_account(user)
        tracked = user.respond_to?(:add_auth_provisioned_at)
        return if tracked && user.add_auth_provisioned_at
        @store.provision(user: user)
        @store.update_account(user: user, add_auth_provisioned_at: @clock.now) if tracked
      end

      def with_account_change(user:, session:, purpose:)
        outcome = Result.failure(reason: :elevation_required)
        return outcome unless @sessions && @step_up_policy
        authorization = @sessions.with_elevation(user: user, session: session, purpose: purpose, policy: @step_up_policy) do |account|
          outcome = @policy.allowed?(account, purpose: :manage) ? yield(account) : failure
        end
        authorization.success? ? outcome : authorization
      end

      # nil when no password decision is needed, true when the confirmer proved
      # the account's password, :replaced when they chose a new one, and false
      # otherwise. A wrong current password never falls through to replacement.
      def adopt_password(user, current_password:, password:)
        return unless @policy.password_account?(user)
        if current_password.is_a?(String) && current_password.bytesize <= 1024 && @store.password_matches?(user: user, password: current_password)
          return true
        end
        current_password.nil? && valid_new_password?(password) && :replaced
      end

      # A new password for an account whose address was never proved retires
      # everything made before now: sessions, outstanding proofs and
      # ceremonies, passkeys and provider bindings.
      def replace_unproved_password(user, password:, at:)
        @store.replace_password(user: user, password: password)
        clear_password_lock(user)
        @store.revoke_authority(user: user, at: at, credentials: true)
        @external_bindings&.revoke_all_in_transaction(user_id: user.id, at: at)
        @notify.call(user: user, kind: :password_changed, at: at)
      end

      # A pending address is held only while a live proof for it exists, so a
      # fresh proof takes the claim again and yields to a newer owner.
      def hold_pending_address(user)
        pending = normalize(user.unconfirmed_email.to_s)
        return unless pending
        @store.claim_address(user: user, digest: address_digest(pending), address: pending, state: "pending", now: @clock.now)
      end

      def accepted = Result.success(user: nil, strategy: :account_request)
      def failure = Result.failure(reason: :invalid_credentials)

      def normalize(value)
        return unless value.is_a?(String) && value.valid_encoding? && value.bytesize.between?(1, 254)
        value = value.strip.downcase
        value if value.match?(/\A[^\s@]+@[^\s@]+\z/) && value.bytesize <= 254
      end

      def address_digest(email) = @digest.digest("account-address:#{normalize(email)}")

      def recipient_for(user, purpose)
        if purpose == "confirm"
          normalize(user.unconfirmed_email.to_s.empty? ? user.email_address : user.unconfirmed_email)
        elsif purpose == "reset_password" && @policy.unconfirmed_reset?(user)
          normalize(user.email_address)
        else
          return unless @policy.trusted_address?(user)
          address = normalize(@trusted_address.call(user))
          address if address == normalize(user.email_address)
        end
      end

      def version(user, purpose)
        @digest.digest(JSON.generate([purpose, user.id, user.email_address, user.unconfirmed_email,
          user.password_digest, user.confirmed_at&.to_f, user.locked_at&.to_f, user.disabled_at&.to_f,
          user.deleted_at&.to_f, user.add_auth_manual_lock]))
      end

      def issue_in_transaction(user:, purpose:, recipient:, request_id: @random.uuid)
        token = "ac1:#{@random.urlsafe_base64(32)}"
        digest = @digest.digest(token)
        expires_at = @clock.now + @lifetime
        payload = @cipher.encrypt(token: JSON.generate(token: token, recipient: recipient, purpose: purpose), digest: digest, expires_at: expires_at)
        @store.replace_pending(user: user, purpose: purpose, digest: digest, request_id: request_id,
          address_digest: address_digest(recipient), account_version: version(user, purpose),
          expires_at: expires_at, delivery_payload: payload, created_at: @clock.now)
      end

      def rejection(user, record, purpose: record&.purpose)
        return :invalid_credentials unless user && record && record.purpose == purpose && PURPOSES.include?(purpose)
        return :consumed_token if record.consumed_at
        return :revoked_token if record.revoked_at
        return :expired_token if record.expires_at <= @clock.now
        return :invalid_credentials unless @policy.allowed?(user, purpose: purpose)
        recipient = recipient_for(user, purpose)
        return :invalid_credentials unless recipient && record.address_digest == address_digest(recipient) && record.account_version == version(user, purpose)
        nil
      end

      def delivery_details(user, record)
        raw = @cipher.decrypt(payload: record.delivery_payload, digest: record.digest)
        return unless raw
        payload = JSON.parse(raw)
        return unless payload["purpose"] == record.purpose && payload["recipient"] == recipient_for(user, record.purpose) &&
          payload["token"].is_a?(String) && @digest.matches?(record.digest, payload["token"])
        {recipient: payload.fetch("recipient"), token: payload.fetch("token"), purpose: record.purpose,
         providers: (record.purpose == "confirm") ? unadopted_providers(user) : []}
      rescue JSON::ParserError, KeyError
        nil
      end
    end
  end
end
