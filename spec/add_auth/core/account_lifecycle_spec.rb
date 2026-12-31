# frozen_string_literal: true

require "spec_helper"

RSpec.describe AddAuth::Core::AccountLifecycle do
  let(:now) { Time.utc(2026, 9, 8) }
  let(:clock) { double(now: now) }
  let(:account_type) do
    Struct.new(:id, :email_address, :password_digest, :add_auth_authority,
      :confirmed_at, :unconfirmed_email, :locked_at, :disabled_at, :deleted_at,
      :add_auth_manual_lock, :add_auth_provisioned_at, :add_auth_locked_until, :failed_attempts)
  end
  let(:proof_type) do
    Struct.new(:user, :purpose, :digest, :request_id, :address_digest,
      :account_version, :expires_at, :delivery_payload, :created_at,
      :consumed_at, :revoked_at)
  end
  let(:user) do
    account_type.new(id: 7, email_address: "account@example.test", password_digest: "current-version",
      add_auth_authority: "add_auth", confirmed_at: nil, unconfirmed_email: nil,
      locked_at: nil, disabled_at: nil, deleted_at: nil, add_auth_manual_lock: false)
  end
  let(:store) { double("transactional account store") }
  let(:digest) { AddAuth::Core::Digest::Hmac.new(salt: "account-test", secret: "secret" * 16) }
  let(:cipher) { double(encrypt: "encrypted payload") }
  let(:policy) { AddAuth::Core::AccountPolicy.new(enabled: true, clock: clock) }
  let(:notify) { double(call: nil) }
  let(:sessions) { double }
  let(:step_up) { double }
  let(:mapper) { ->(_profile) { {} } }
  let(:token) { "ac1:" + "a" * 43 }
  let(:record) { nil }
  let(:bindings) { nil }
  subject(:accounts) do
    described_class.new(store: store, digest: digest, delivery_cipher: cipher, policy: policy,
      password_policy: ->(password) { password.length >= 12 && password.bytesize <= 72 },
      trusted_address: ->(account) { account.email_address }, clock: clock,
      random: double(uuid: "issuance", urlsafe_base64: "a" * 43), notify: notify,
      sessions: sessions, step_up_policy: step_up, profile_attributes: mapper, external_bindings: bindings)
  end

  before do
    allow(store).to receive(:with_user) { |**_, &block| block.call(user) }
    allow(store).to receive(:with_token) { |**_, &block| block.call(user, record) }
    allow(store).to receive(:inspect_token) { [user, record] }
    allow(store).to receive(:issued?).and_return(false)
    allow(store).to receive(:replace_pending) do |**attributes|
      @proof = proof_type.new(**attributes)
    end
    allow(store).to receive(:update_account) do |user:, **attributes|
      attributes.each { |field, value| user.public_send("#{field}=", value) }
    end
    allow(store).to receive(:consume) { |record:, at:| record.consumed_at = at }
    allow(store).to receive(:provision)
    allow(store).to receive(:revoke_authority)
    allow(store).to receive(:password_matches?) { |user:, password:| password == "registrant-password" }
  end

  it "validates registration before persistence and keeps duplicates generic" do
    expect(store).not_to receive(:create_account)
    ["short", "é" * 40, "long\0invalid-password", nil].each do |password|
      expect(accounts.register(identifier: user.email_address, password: password).reason).to eq(:invalid_credentials)
    end
    expect(accounts.register(identifier: "invalid", password: "valid-account-password").success?).to be(false)
  end

  it "reserves the address and records confirmation without provisioning or login" do
    allow(store).to receive(:create_account) { |**_, &block|
      block.call(user)
      :created
    }
    expect(store).to receive(:claim_address).with(user: user, digest: kind_of(String), address: user.email_address, state: "current", now: now)
    result = accounts.register(identifier: " Account@example.test ", password: "valid-account-password", profile: {admin: true})
    expect(result.success?).to be(true)
    expect(result.user).to be_nil
    expect(store).to have_received(:create_account).with(email: user.email_address, password: "valid-account-password", profile: {}, replacing: nil)
    expect(@proof.purpose).to eq("confirm")
    expect(store).not_to have_received(:provision)
    expect(store).not_to have_received(:revoke_authority)
    allow(store).to receive(:create_account).and_return(:duplicate)
    expect(accounts.register(identifier: user.email_address, password: "valid-account-password").user).to be_nil
    allow(store).to receive(:create_account).and_return(:invalid)
    expect(accounts.register(identifier: user.email_address, password: "valid-account-password").success?).to be(false)
  end

  context "with an explicit host profile mapper" do
    let(:mapper) { ->(profile) { profile.slice(:name, :consent, :add_auth_authority) } }

    it "passes reviewed name and consent fields through the host validation boundary" do
      expect(store).to receive(:create_account).with(email: user.email_address, password: "valid-account-password", profile: {name: "Reader", consent: true}, replacing: nil).and_return(:invalid)
      expect(accounts.register(identifier: user.email_address, password: "valid-account-password", profile: {name: "Reader", consent: true, role: "admin"}).success?).to be(false)
    end

    it "rejects authentication authority in the mapped profile" do
      expect(store).not_to receive(:create_account)
      expect { accounts.register(identifier: user.email_address, password: "valid-account-password", profile: {add_auth_authority: "add_auth"}) }.to raise_error(AddAuth::Error, /host profile fields/)
    end
  end

  context "with an issued confirmation" do
    let(:record) { @proof }
    before { accounts.issue(identifier: user.email_address, purpose: :confirm) }

    it "keeps preview inert and provisions once on explicit consumption" do
      2.times { expect(accounts.preview(token: token, purpose: :confirm).success?).to be(true) }
      expect(record.consumed_at).to be_nil
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "registrant-password").success?).to be(true)
      expect(user.confirmed_at).to eq(now)
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "registrant-password").reason).to eq(:consumed_token)
      expect(store).to have_received(:provision).with(user: user).once
      expect(store).not_to have_received(:revoke_authority)
    end

    it "does not confirm a password account for someone who cannot prove or replace its password" do
      allow(store).to receive(:replace_password)
      expect(accounts.password_proof_required?(user: user, purpose: :confirm)).to be(true)
      expect(accounts.password_proof_required?(user: user, purpose: :unlock)).to be(false)
      expect(accounts.consume(token: token, purpose: :confirm).reason).to eq(:invalid_credentials)
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "someone-elses-guess").reason).to eq(:invalid_credentials)
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "wrong", password: "valid-account-password").reason).to eq(:invalid_credentials)
      expect(accounts.consume(token: token, purpose: :confirm, password: "short").reason).to eq(:invalid_credentials)
      expect(accounts.consume(token: token, purpose: :confirm, current_password: ["registrant-password"]).reason).to eq(:invalid_credentials)
      expect(user.confirmed_at).to be_nil
      expect(record.consumed_at).to be_nil
      expect(store).not_to have_received(:replace_password)
      expect(store).not_to have_received(:provision)
    end

    it "lets the address owner replace the registrant's password, retiring everything made before confirmation" do
      expect(store).to receive(:replace_password).with(user: user, password: "owners-new-password")
      expect(accounts.consume(token: token, purpose: :confirm, password: "owners-new-password", keep_providers: true).success?).to be(true)
      expect(store).to have_received(:revoke_authority).with(user: user, at: now, credentials: true)
      expect(notify).to have_received(:call).with(user: user, kind: :password_changed, at: now)
      expect(user.confirmed_at).to eq(now)
      expect(record.consumed_at).to eq(now)
      expect(store).to have_received(:provision).with(user: user).once
    end

    it "rejects wrong purpose, changed address or changed account state without consuming" do
      expect(accounts.consume(token: token, purpose: :reset_password, password: "valid-account-password").reason).to eq(:invalid_credentials)
      user.email_address = "changed@example.test"
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "registrant-password").success?).to be(false)
      user.email_address = "account@example.test"
      user.password_digest = "new-password-version"
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "registrant-password").success?).to be(false)
      expect(record.consumed_at).to be_nil
    end

    it "rejects expired and revoked proofs and malformed input" do
      record.expires_at = now
      expect(accounts.consume(token: token, purpose: :confirm).reason).to eq(:expired_token)
      record.expires_at = now + 60
      record.revoked_at = now
      expect(accounts.consume(token: token, purpose: :confirm).reason).to eq(:revoked_token)
      expect(accounts.preview(token: [], purpose: :confirm).reason).to eq(:invalid_credentials)
      expect(accounts.preview(token: token, purpose: :unknown).success?).to be(false)
    end
  end

  # Pre-account takeover: someone else enrolled this address with their own
  # provider account before the mailbox owner proved the address.
  context "with a provider binding made before the address was confirmed" do
    let(:bound) { {7 => ["attacker-google"]} }
    let(:bindings) do
      double("external bindings").tap do |port|
        allow(port).to receive(:provider_ids) { |user_id:| bound.fetch(user_id, []).uniq.sort }
        allow(port).to receive(:revoke_all_in_transaction) { |user_id:, at:| bound.delete(user_id).to_a.size }
      end
    end
    let(:record) { @proof }
    before do
      # An account created through a provider has no password to prove.
      user.password_digest = nil
      accounts.issue(identifier: user.email_address, purpose: :confirm)
      allow(cipher).to receive(:decrypt) { JSON.generate(token: token, recipient: user.email_address, purpose: "confirm") }
    end

    it "asks for no password, and removes the binding with a replaced password when the account has one" do
      expect(accounts.password_proof_required?(user: user, purpose: :confirm)).to be(false)
      user.password_digest = "attackers-password"
      accounts.issue(identifier: user.email_address, purpose: :confirm)
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, @proof) }
      allow(store).to receive(:replace_password)
      expect(accounts.consume(token: token, purpose: :confirm, password: "owners-new-password", keep_providers: true).success?).to be(true)
      expect(bound).to be_empty
      expect(store).to have_received(:revoke_authority).with(user: user, at: now, credentials: true)
    end

    it "names the bound provider in the inert preview and the delivered proof" do
      expect(accounts.preview(token: token, purpose: :confirm).credential).to eq(["attacker-google"])
      expect(accounts.send(:delivery_details, user, @proof)).to include(providers: ["attacker-google"], purpose: "confirm")
      expect(bindings).not_to have_received(:revoke_all_in_transaction)
    end

    it "revokes the unadopted binding when the mailbox owner confirms without choosing to keep it" do
      expect(accounts.consume(token: token, purpose: :confirm).success?).to be(true)
      expect(bindings).to have_received(:revoke_all_in_transaction).with(user_id: 7, at: now).once
      expect(user.confirmed_at).to eq(now)
      expect(bound).to be_empty
    end

    it "treats anything but an explicit true as a removal" do
      ["keep", 1, nil].each do |choice|
        bound[7] = ["attacker-google"]
        user.confirmed_at = nil
        @proof.consumed_at = nil
        expect(accounts.consume(token: token, purpose: :confirm, keep_providers: choice).success?).to be(true)
        expect(bound).to be_empty
      end
    end

    it "keeps the binding only on the address owner's explicit choice" do
      expect(accounts.consume(token: token, purpose: :confirm, keep_providers: true).success?).to be(true)
      expect(bindings).not_to have_received(:revoke_all_in_transaction)
      expect(bound).to eq(7 => ["attacker-google"])
    end

    it "does not reopen the choice once the address has been confirmed" do
      user.confirmed_at = now - 60
      expect(accounts.preview(token: token, purpose: :confirm).success?).to be(false)
      user.unconfirmed_email = "next@example.test"
      expect(accounts.send(:unadopted_providers, user)).to be_empty
      expect(bindings).not_to have_received(:provider_ids)
    end
  end

  context "with an automatic password lock" do
    let(:record) { @proof }
    before do
      user.confirmed_at = now - 86_400
      accounts.issue(identifier: user.email_address, purpose: :reset_password)
      allow(store).to receive(:replace_password)
    end

    it "clears a brute-force lock and its counter on a proved reset" do
      user.locked_at = now - 10
      user.add_auth_locked_until = now + 3600
      user.failed_attempts = 20
      allow(store).to receive(:inspect_token) { [user, record] }
      # The lock changed the account version; reissue as a real host would.
      accounts.issue(identifier: user.email_address, purpose: :reset_password)
      expect(accounts.consume(token: token, purpose: :reset_password, password: "valid-account-password").success?).to be(true)
      expect([user.locked_at, user.add_auth_locked_until, user.failed_attempts]).to eq([nil, nil, 0])
      expect(store).to have_received(:revoke_authority).with(user: user, at: now)
    end

    it "keeps passkeys on a reset of a confirmed account" do
      expect(accounts.consume(token: token, purpose: :reset_password, password: "valid-account-password").success?).to be(true)
      expect(store).to have_received(:revoke_authority).with(user: user, at: now).once
    end

    it "retires every credential made before confirmation on a reset of a never-confirmed account" do
      user.confirmed_at = nil
      optional = described_class.new(store: store, digest: digest, delivery_cipher: cipher,
        policy: AddAuth::Core::AccountPolicy.new(enabled: true, clock: clock, confirmation_required: false, reset_unconfirmed: true),
        password_policy: ->(password) { password.length >= 12 }, trusted_address: ->(account) { account.email_address },
        clock: clock, random: double(uuid: "issuance", urlsafe_base64: "a" * 43), notify: notify)
      optional.issue(identifier: user.email_address, purpose: :reset_password)
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, @proof) }
      expect(optional.consume(token: token, purpose: :reset_password, password: "valid-account-password").success?).to be(true)
      expect(store).to have_received(:revoke_authority).with(user: user, at: now, credentials: true).once
      expect(user.confirmed_at).to be_nil
    end

    it "never clears a manual lock" do
      user.locked_at = now - 10
      user.add_auth_manual_lock = true
      user.failed_attempts = 3
      accounts.issue(identifier: user.email_address, purpose: :reset_password)
      expect(accounts.consume(token: token, purpose: :reset_password, password: "valid-account-password").success?).to be(true)
      expect(user.locked_at).to eq(now - 10)
      expect(user.failed_attempts).to eq(3)
    end
  end

  it "keeps unknown and ineligible account requests generic and does not issue proof" do
    user.disabled_at = now
    expect(accounts.issue(identifier: user.email_address, purpose: :reset_password).success?).to be(true)
    expect(accounts.issue(identifier: [], purpose: :reset_password).success?).to be(true)
    expect(accounts.issue(identifier: user.email_address, purpose: :unknown).success?).to be(false)
    expect(store).not_to have_received(:replace_pending)
  end

  it "requires current purpose-bound elevation for password changes" do
    expect(sessions).to receive(:with_elevation).with(user: user, session: :browser, purpose: :change_password, policy: step_up).and_return(AddAuth::Result.failure(reason: :elevation_required))
    expect(store).not_to receive(:replace_password)
    expect(accounts.change_password(user: user, session: :browser, password: "replacement-password").reason).to eq(:elevation_required)
  end

  describe "address change" do
    before do
      user.confirmed_at = now
      allow(sessions).to receive(:with_elevation) { |**_, &block|
        block.call(user)
        AddAuth::Result.success(user: user, strategy: :step_up)
      }
    end

    it "claims the address, records it as pending and issues proof to it" do
      expect(store).to receive(:claim_address).with(user: user, digest: kind_of(String), address: "next@example.test", state: "pending", now: now)
      expect(accounts.change_email(user: user, session: :browser, identifier: " Next@example.test ").success?).to be(true)
      expect(user.unconfirmed_email).to eq("next@example.test")
      expect(@proof.purpose).to eq("confirm")
    end

    it "answers a taken address as it answers a free one, and issues nothing" do
      allow(store).to receive(:claim_address).and_raise(described_class::Conflict)
      taken = accounts.change_email(user: user, session: :browser, identifier: "taken@example.test")
      allow(store).to receive(:claim_address)
      free = accounts.change_email(user: user, session: :browser, identifier: "free@example.test")
      expect([taken.success?, taken.strategy, taken.user]).to eq([free.success?, free.strategy, free.user])
      expect(store).to have_received(:replace_pending).once
    end

    it "withdraws a pending change when the current address is entered" do
      user.unconfirmed_email = "pending@example.test"
      expect(store).to receive(:release_address).with(user: user, state: "pending")
      expect(store).not_to receive(:claim_address)
      expect(accounts.change_email(user: user, session: :browser, identifier: user.email_address).success?).to be(true)
      expect(user.unconfirmed_email).to be_nil
      expect(store).not_to have_received(:replace_pending)
    end

    it "takes the claim again for a fresh proof and stays silent when another account now holds it" do
      user.unconfirmed_email = "pending@example.test"
      expect(store).to receive(:claim_address).with(user: user, digest: kind_of(String), address: "pending@example.test", state: "pending", now: now)
      expect(accounts.issue(identifier: user.email_address, purpose: :confirm).success?).to be(true)
      expect(store).to have_received(:replace_pending).once
      allow(store).to receive(:claim_address).and_raise(described_class::Conflict)
      expect(accounts.issue(identifier: user.email_address, purpose: :confirm).success?).to be(true)
      expect(store).to have_received(:replace_pending).once
    end

    it "refuses to confirm a pending address whose claim is no longer held" do
      user.unconfirmed_email = "pending@example.test"
      accounts.issue(identifier: user.email_address, purpose: :confirm) if allow(store).to receive(:claim_address)
      live = @proof
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, live) }
      allow(store).to receive(:promote_address).and_raise(described_class::Conflict)
      expect(accounts.consume(token: token, purpose: :confirm).success?).to be(false)
      expect(user.email_address).to eq("account@example.test")
      expect(live.consumed_at).to be_nil
    end

    it "asks no password to confirm a changed address on an account that has proved one before" do
      user.unconfirmed_email = "pending@example.test"
      accounts.issue(identifier: user.email_address, purpose: :confirm) if allow(store).to receive(:claim_address)
      live = @proof
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, live) }
      allow(store).to receive(:promote_address)
      expect(accounts.password_proof_required?(user: user, purpose: :confirm)).to be(false)
      expect(accounts.consume(token: token, purpose: :confirm).success?).to be(true)
      expect(user.email_address).to eq("pending@example.test")
    end

    # The same takeover through the other door: a never-confirmed account
    # points itself at someone else's address and waits for them to confirm.
    it "treats a changed address on a never-confirmed account as that account's first confirmation" do
      user.confirmed_at = nil
      user.unconfirmed_email = "pending@example.test"
      accounts.issue(identifier: user.email_address, purpose: :confirm) if allow(store).to receive(:claim_address)
      live = @proof
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, live) }
      allow(store).to receive(:promote_address)
      allow(store).to receive(:replace_password)
      expect(accounts.password_proof_required?(user: user, purpose: :confirm)).to be(true)
      expect(accounts.consume(token: token, purpose: :confirm).success?).to be(false)
      expect(user.email_address).to eq("account@example.test")
      expect(store).not_to have_received(:promote_address)
      expect(accounts.consume(token: token, purpose: :confirm, password: "owners-new-password").success?).to be(true)
      expect(store).to have_received(:replace_password).with(user: user, password: "owners-new-password")
      expect(store).to have_received(:revoke_authority).with(user: user, at: now, credentials: true)
      expect(user.email_address).to eq("pending@example.test")
      expect(user.confirmed_at).to eq(now)
    end
  end

  it "fences direct address updates only when account lifecycle owns the fields" do
    expect { described_class.validate_host_write!(changes: {"email_address" => ["before", "after"]}, enabled: true) }.to raise_error(AddAuth::Error)
    expect { described_class.validate_host_write!(changes: {unconfirmed_email: [nil, "pending"]}, enabled: true) }.to raise_error(AddAuth::Error)
    expect { described_class.validate_host_write!(changes: {email_address: ["before", "after"]}, enabled: false) }.not_to raise_error
    expect { described_class.validate_host_write!(changes: {disabled_at: [nil, now]}, enabled: true) }.not_to raise_error
  end

  it "maps host password rejection without claiming a completed change" do
    user.confirmed_at = now
    allow(sessions).to receive(:with_elevation) { |**_, &block| block.call(user) }
    allow(store).to receive(:replace_password).and_raise(described_class::InvalidPassword)
    expect(accounts.change_password(user: user, session: :browser, password: "replacement-password").reason).to eq(:invalid_credentials)
    expect(store).not_to have_received(:revoke_authority)
    expect(notify).not_to have_received(:call)
  end

  it "changes passwords under the live grant and revokes every existing authority" do
    user.confirmed_at = now
    allow(sessions).to receive(:with_elevation) { |**_, &block|
      block.call(user)
      AddAuth::Result.success(user: user, strategy: :step_up)
    }
    expect(store).to receive(:replace_password).with(user: user, password: "replacement-password")
    expect(accounts.change_password(user: user, session: :browser, password: "replacement-password").success?).to be(true)
    expect(store).to have_received(:revoke_authority).with(user: user, at: now)
    expect(notify).to have_received(:call).with(user: user, kind: :password_changed, at: now)
    user.disabled_at = now
    expect(accounts.change_password(user: user, session: :browser, password: "replacement-password").success?).to be(false)
  end

  it "requires a separate deletion purpose and rolls host refusal into a failure" do
    expect(sessions).to receive(:with_elevation).with(user: user, session: :browser, purpose: :delete_account, policy: step_up).and_return(AddAuth::Result.failure(reason: :elevation_required))
    expect(accounts.delete_account(user: user, session: :browser).reason).to eq(:elevation_required)
    user.confirmed_at = now
    allow(sessions).to receive(:with_elevation) { |**_, &block| block.call(user) }
    allow(store).to receive(:delete_account).and_raise(described_class::DeletionRejected)
    expect(accounts.delete_account(user: user, session: :browser).reason).to eq(:invalid_credentials)
  end

  context "with optional confirmation" do
    let(:policy) { AddAuth::Core::AccountPolicy.new(enabled: true, confirmation_required: false, clock: clock) }
    let(:grant) { AddAuth::Core::Sessions::Grant.new(session: :persisted_session, bearer: "secret") }

    before do
      allow(store).to receive(:create_account) { |**_, &block|
        block.call(user)
        :created
      }
      allow(store).to receive(:claim_address)
      allow(store).to receive(:finalize_session) { |**_, &block| block.call(:transaction_writer) }
      allow(sessions).to receive(:create_in_transaction).and_return(grant)
    end

    it "provisions and finalizes only the new account with truthful verification" do
      result = accounts.register(identifier: user.email_address, password: "valid-account-password", replacing: :previous, ip_address: "127.0.0.1")
      expect(result.grant).to eq(grant)
      expect(user.confirmed_at).to be_nil
      expect(user.add_auth_provisioned_at).to eq(now)
      expect(store).to have_received(:provision).once
      expect(sessions).to have_received(:create_in_transaction).with(user: user, method: :password,
        persist: :transaction_writer, replacing: :previous, ip_address: "127.0.0.1", user_agent: nil, remember: false)
      expect(store).not_to have_received(:replace_pending)
      expect(accounts.registration_next_path).to eq("/sign-in")
    end

    it "never returns a grant from duplicate or rolled-back registration" do
      allow(store).to receive(:create_account).and_return(:duplicate)
      expect(accounts.register(identifier: user.email_address, password: "valid-account-password").grant).to be_nil
      expect(store).not_to have_received(:provision)
      allow(store).to receive(:create_account) { |**_, &block|
        block.call(user)
        :duplicate
      }
      expect(accounts.register(identifier: user.email_address, password: "valid-account-password").grant).to be_nil
    end

    it "rejects denied session finalization so the store rolls back its transaction" do
      allow(sessions).to receive(:create_in_transaction).and_return(nil)
      expect(accounts.register(identifier: user.email_address, password: "valid-account-password").reason).to eq(:invalid_credentials)
    end

    it "does not provision again when a later independent confirmation is consumed" do
      accounts.register(identifier: user.email_address, password: "valid-account-password")
      accounts.issue(identifier: user.email_address, purpose: :confirm)
      allow(store).to receive(:with_token) { |**_, &block| block.call(user, @proof) }
      expect(accounts.consume(token: token, purpose: :confirm, current_password: "registrant-password")).to be_success
      expect(user.confirmed_at).to eq(now)
      expect(store).to have_received(:provision).once
    end

    it "does not issue unconfirmed unlock or reset mail through a permissive trusted-address callback" do
      expect(accounts.issue(identifier: user.email_address, purpose: :reset_password)).to be_success
      user.locked_at = now
      expect(accounts.issue(identifier: user.email_address, purpose: :unlock)).to be_success
      expect(store).not_to have_received(:replace_pending)
    end
  end
end
