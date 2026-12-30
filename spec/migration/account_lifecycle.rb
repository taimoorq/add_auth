# frozen_string_literal: true

require "spec_helper"
require "rails"
require "devise"
require_relative "../support/devise_source_host"

RSpec.describe "Account lifecycle in the adopted Rails host" do
  it "registers, confirms, resets and revokes through real transactions and encrypted proof delivery" do
    Dir.mktmpdir("add-auth-lifecycle-") do |directory|
      profile = (ENV["ADD_AUTH_MIGRATION_POSTGRES"] == "1") ? :uuid : :standard
      host = DeviseSourceHost.new(directory)
      host.prepare(profile: profile)
      host.prepare_accounts
      host.password_destination(profile: profile)
      File.write(File.join(host.root, "app/controllers/verified_accounts_controller.rb"), <<~RUBY)
        class VerifiedAccountsController < ApplicationController
          def index = render html: "<h1>Signed in</h1>".html_safe, layout: false
        end
      RUBY
      routes = File.join(host.root, "config/routes.rb")
      File.write(routes, File.read(routes).sub("Rails.application.routes.draw do", "Rails.application.routes.draw do" + "\n  root to: 'verified_accounts#index'"))
      host.run("generate", "add_auth:accounts")
      host.run("db:migrate")
      File.open(File.join(host.root, "config/initializers/add_auth.rb"), "a") do |file|
        file.puts <<~RUBY
          AddAuth.configuration.lifecycle.enabled = true
          AddAuth.configuration.eligible = ->(_user) { true }
          AddAuth.configuration.lifecycle.provision = ->(user) { user.update_columns(sign_in_count: user.sign_in_count + 1) }
        RUBY
      end
      if ENV["ADD_AUTH_EJECT_UI"] == "1"
        host.runner(<<~RUBY)
          require "add_auth/rails/ejection"
          ejection = AddAuth::Rails::Ejection.new(host_root: Rails.root)
          %i[views controllers javascript mailer_views].each { |kind| ejection.install(kind: kind) }
        RUBY
      end
      output = host.runner(<<~RUBY)
        require "add_auth/rails/doctor"
        runtime = AddAuth::Rails::Runtime
        problems = AddAuth::Rails::Doctor.new.call
        abort "lifecycle doctor failed: \#{problems.join('; ')}" unless problems.empty?
        lifecycle = runtime.accounts
        email = "new-account@example.test"
        result = lifecycle.register(identifier: email, password: "new-account-password")
        abort "registration failed" unless result.success? && result.user.nil?
        user = User.find_by!(email_address: email)
        abort "unconfirmed user admitted" if runtime.sessions.start(user: user, method: :password)
        abort "registration provisioned too early" unless user.sign_in_count == 0
        proof = AddAuthAccountToken.find_by!(user_id: user.id, purpose: "confirm")
        delivery = lifecycle.claim_delivery(digest: proof.digest)
        abort "encrypted recipient incorrect" unless delivery[:recipient] == email
        token = delivery[:token]
        abort "raw proof was persisted" if proof.attributes.values.any? { |value| value.to_s.include?(token) }
        2.times { abort "preview failed" unless lifecycle.preview(token: token, purpose: :confirm).success? }
        abort "preview consumed proof" if proof.reload.consumed_at
        abort "wrong purpose accepted" if lifecycle.consume(token: token, purpose: :unlock).success?
        abort "mailbox proof alone confirmed a password account" if lifecycle.consume(token: token, purpose: :confirm).success? || lifecycle.consume(token: token, purpose: :confirm, current_password: "not-the-password").success?
        abort "refused confirmation changed state" if proof.reload.consumed_at || user.reload.confirmed_at
        abort "confirmation failed" unless lifecycle.consume(token: token, purpose: :confirm, current_password: "new-account-password").success?
        abort "confirmation created a session" if Session.where(user_id: user.id).exists?
        abort "host provisioning failed" unless user.reload.sign_in_count == 1
        abort "confirmation replay accepted" unless lifecycle.consume(token: token, purpose: :confirm, current_password: "new-account-password").reason == :consumed_token
        abort "host provisioning repeated" unless user.reload.sign_in_count == 1
        grant = runtime.sessions.start(user: user, method: :password)
        abort "confirmed user denied" unless grant
        initial_count = User.count
        abort "duplicate registration leaked" unless lifecycle.register(identifier: email, password: "other-strong-password").success?
        abort "duplicate account created" unless User.count == initial_count
        lifecycle.issue(identifier: email, purpose: :reset_password)
        reset = AddAuthAccountToken.where(user_id: user.id, purpose: "reset_password").last
        delivery = lifecycle.claim_delivery(digest: reset.digest)
        abort "reset token unavailable" unless delivery
        abort "invalid new password accepted" if lifecycle.consume(token: delivery[:token], purpose: :reset_password, password: "short").success?
        abort "invalid attempt burned reset" if reset.reload.consumed_at
        abort "password reset failed" unless lifecycle.consume(token: delivery[:token], purpose: :reset_password, password: "replacement-account-password").success?
        abort "prior session survived reset" if runtime.sessions.resume(signed_value: grant.bearer)
        abort "old password survived reset" if user.reload.authenticate("new-account-password")
        abort "new password failed" unless user.authenticate("replacement-account-password")
        abort "reset replay accepted" if lifecycle.consume(token: delivery[:token], purpose: :reset_password, password: "another-account-password").success?
        User.validate do
          if password && password.include?(email_address.split("@").first)
            errors.add(:password, "cannot contain the account name")
          end
        end
        preserved = runtime.sessions.start(user: user, method: :password)
        lifecycle.issue(identifier: email, purpose: :reset_password)
        restricted = AddAuthAccountToken.where(user_id: user.id, purpose: "reset_password").last
        restricted_token = lifecycle.claim_delivery(digest: restricted.digest).fetch(:token)
        abort "host reset validator bypassed" if lifecycle.consume(token: restricted_token, purpose: :reset_password, password: "new-account-forbidden").success?
        abort "invalid host password burned proof" if restricted.reload.consumed_at
        abort "invalid host password revoked session" unless runtime.sessions.resume(signed_value: preserved.bearer)
        abort "invalid host password persisted" unless user.reload.authenticate("replacement-account-password")
        elevation = runtime.elevate_password(user: user, session: preserved.session, purpose: :change_password,
          password: "replacement-account-password", ip: "127.0.0.1", challenge_token: nil)
        abort "password change elevation failed" unless elevation.success?
        abort "host change validator bypassed" if lifecycle.change_password(user: user, session: elevation.session, password: "new-account-forbidden").success?
        abort "valid host password denied" unless lifecycle.change_password(user: user, session: elevation.session, password: "allowed-replacement-password").success?
        abort "host password change not persisted" unless user.reload.authenticate("allowed-replacement-password")
        abort "host password change did not revoke" if runtime.sessions.resume(signed_value: elevation.credential.bearer)
        begin
          user.update!(email_address: "bypassed-claims@example.test")
          abort "direct host email write bypassed address ownership"
        rescue AddAuth::Error
          abort "rejected host address write persisted" unless user.reload.email_address == email
        end
        lifecycle.issue(identifier: email, purpose: :reset_password)
        pending = AddAuthAccountToken.where(user_id: user.id, purpose: "reset_password").last
        user.update!(disabled_at: Time.current)
        abort "disabled account's proof remained deliverable" if lifecycle.claim_delivery(digest: pending.digest)
        abort "disabled account admitted" if runtime.sessions.start(user: user, method: :password)
        abort "unknown email response differs" unless lifecycle.issue(identifier: "absent@example.test", purpose: :reset_password).success?
        puts "registration/confirmation/reset/revocation verified"
      RUBY
      expect(output).to include("registration/confirmation/reset/revocation verified")
      request_output = host.runner(<<~RUBY)
        ActiveJob::Base.queue_adapter = :inline
        ActionMailer::Base.deliveries.clear
        client = ActionDispatch::Integration::Session.new(Rails.application)
        original = User.find_by!(email_address: "source-0@example.test")
        old_reset = original.password_reset_token
        client.get "/passwords/\#{old_reset}/edit"
        abort "stock reset URL remained active" unless client.response.status == 302 && client.response.location.end_with?("/account/requests/reset_password")
        client.patch "/passwords/\#{old_reset}", params: {password: "stock-bypass-password", password_confirmation: "stock-bypass-password"}
        abort "stock reset mutation remained active" unless client.response.status == 303 && !original.reload.authenticate("stock-bypass-password")
        client.get "/account/sign-up"
        abort "registration form missing" unless client.response.status == 200 && client.response.body.include?("Create account")
        abort "auth page cached" unless client.response.headers["Cache-Control"].include?("no-store") && client.response.body.include?("turbo-cache-control")
        client.post "/account/sign-up", params: {email_address: "browser@example.test", password: "short"}, headers: {"Accept" => "text/vnd.turbo-stream.html"}
        abort "Turbo validation contract failed" unless client.response.status == 422 && client.response.body.include?('target="add_auth-content"')
        client.post "/account/sign-up", params: {email_address: "browser@example.test", password: "browser-account-password"}
        abort "registration redirect failed" unless client.response.status == 303
        mail = ActionMailer::Base.deliveries.last
        abort "confirmation mail not delivered" unless mail && mail.to == ["browser@example.test"]
        link = URI.parse(mail.body.decoded.scan(%r{https://[^[:space:]<>]+}).first)
        token = URI.decode_www_form(link.query).to_h.fetch("token")
        record = AddAuthAccountToken.find_by!(digest: AddAuth.configuration.sign_in_token_digest.digest(token))
        abort "delivered payload retained" unless record.delivered_at && record.delivery_payload.nil?
        client.get link.request_uri
        abort "proof GET missing" unless client.response.status == 200 && client.response.body.include?("Confirm this email address") && !record.reload.consumed_at
        abort "proof page does not offer the password decision" unless client.response.body.include?('name="current_password"') && client.response.body.include?("Set a new password and confirm")
        client.head link.request_uri
        abort "mail scanner consumed proof" if record.reload.consumed_at
        client.post link.path, params: {token: token}
        abort "confirmation without the password was accepted" unless client.response.status == 422 && !record.reload.consumed_at && client.response.body.include?('name="current_password"')
        client.post link.path, params: {token: token, current_password: "browser-account-password"}
        abort "confirmation POST failed" unless client.response.status == 303 && record.reload.consumed_at
        client.post "/account/requests/reset_password", params: {email_address: "browser@example.test"}
        abort "reset mail intake failed" unless client.response.status == 303
        abort "reset mail not delivered" unless ActionMailer::Base.deliveries.last.subject == "Choose a new password"
        client.post "/account/requests/reset_password", params: {email_address: "unknown@example.test"}
        abort "unknown-account response leaked" unless client.response.status == 303
        puts "HTML/Turbo/mail/scanner/request contracts verified"
      RUBY
      expect(request_output).to include("HTML/Turbo/mail/scanner/request contracts verified")

      concurrency_output = host.runner(<<~RUBY)
        require "timeout"
        runtime = AddAuth::Rails::Runtime
        ActiveJob::Base.queue_adapter = :test
        def race(count, &operation)
          ready, go = Queue.new, Queue.new
          threads = Array.new(count) do |index|
            Thread.new do
              ActiveRecord::Base.connection_pool.with_connection do
                ready << true
                go.pop
                operation.call(index)
              end
            end
          end
          Timeout.timeout(15) do
            count.times { ready.pop }
            count.times { go << true }
            threads.map(&:value)
          end
        ensure
          threads&.each { |thread| thread.kill if thread.alive? }
        end
        results = race(2) { runtime.accounts.register(identifier: "raced@example.test", password: "race-account-password") }
        abort "registration race leaked account state" unless results.all?(&:success?)
        user = User.find_by!(email_address: "raced@example.test")
        abort "duplicate raced account" unless User.where(email_address: user.email_address).count == 1
        proof = AddAuthAccountToken.find_by!(user_id: user.id, purpose: "confirm")
        token = runtime.accounts.claim_delivery(digest: proof.digest).fetch(:token)
        consumed = race(2) { runtime.accounts.consume(token: token, purpose: :confirm, current_password: "race-account-password") }
        abort "confirmation had multiple winners" unless consumed.count(&:success?) == 1
        abort "confirmation provisioned more than once" unless user.reload.sign_in_count == 1
        # Someone else registered this address with a password of their own.
        abort "squatted registration failed" unless runtime.accounts.register(identifier: "squatted@example.test", password: "squatters-password").success?
        squatted = User.find_by!(email_address: "squatted@example.test")
        squat_proof = AddAuthAccountToken.find_by!(user_id: squatted.id, purpose: "confirm")
        squat_token = runtime.accounts.claim_delivery(digest: squat_proof.digest).fetch(:token)
        abort "address owner was not offered a password decision" unless runtime.accounts.password_proof_required?(user: squatted, purpose: :confirm)
        abort "mailbox proof alone confirmed a squatted account" if runtime.accounts.consume(token: squat_token, purpose: :confirm).success? || squatted.reload.confirmed_at
        abort "weak replacement accepted" if runtime.accounts.consume(token: squat_token, purpose: :confirm, password: "short").success?
        abort "address owner could not take the account" unless runtime.accounts.consume(token: squat_token, purpose: :confirm, password: "owners-new-password").success?
        squatted.reload
        abort "squatter's password survived confirmation" if squatted.authenticate("squatters-password") || !squatted.authenticate("owners-new-password") || !squatted.confirmed_at
        abort "replacement was not provisioned once" unless squatted.sign_in_count == 1
        abort "replacement left the proof reusable" if runtime.accounts.consume(token: squat_token, purpose: :confirm, password: "another-new-password").success?
        abort "replacement confirmation left a session" if Session.where(user_id: squatted.id, revoked_at: nil).exists?
        original = runtime.sessions.start(user: user, method: :password)
        runtime.accounts.issue(identifier: user.email_address, purpose: :reset_password)
        proof = AddAuthAccountToken.find_by!(user_id: user.id, purpose: "reset_password")
        token = runtime.accounts.claim_delivery(digest: proof.digest).fetch(:token)
        consumed = race(2) { |index| runtime.accounts.consume(token: token, purpose: :reset_password, password: "raced-password-\#{index}") }
        abort "reset had multiple winners" unless consumed.count(&:success?) == 1
        abort "prior session survived raced reset" if runtime.sessions.resume(signed_value: original.bearer)
        abort "raced password state diverged" unless 2.times.count { |index| user.reload.authenticate("raced-password-\#{index}") } == 1
        AddAuth.configuration.lifecycle.maximum_attempts = 3
        results = race(3) do
          runtime.sessions.authenticate(identifier: user.email_address, password: "wrong") do
            runtime.authenticate_password(identifier: user.email_address, password: "wrong")
          end
        end
        abort "wrong password created a session" unless results.all?(&:nil?)
        abort "concurrent lock threshold was lost" unless user.reload.failed_attempts == 3 && user.locked_at
        proof = AddAuthAccountToken.find_by!(user_id: user.id, purpose: "unlock")
        token = runtime.accounts.claim_delivery(digest: proof.digest).fetch(:token)
        abort "unlock failed" unless runtime.accounts.consume(token: token, purpose: :unlock).success?
        abort "unlock state wrong" unless user.reload.locked_at.nil? && user.failed_attempts == 0

        # A stranger's guesses lock only the password method: existing sessions
        # and the account survive, and a proved reset ends the lock.
        current_password = %w[raced-password-0 raced-password-1].find { |candidate| user.authenticate(candidate) }
        survivor = runtime.sessions.start(user: user, method: :password)
        abort "pre-lock session missing" unless survivor
        3.times do
          runtime.sessions.authenticate(identifier: user.email_address, password: "wrong") do
            runtime.authenticate_password(identifier: user.email_address, password: "wrong")
          end
        end
        abort "automatic lock missing" unless user.reload.locked_at && user.add_auth_locked_until
        abort "automatic lock revoked existing sessions" unless runtime.sessions.resume(signed_value: survivor.bearer)
        abort "automatic lock denied the whole account" unless runtime.account_policy.allowed?(user)
        abort "locked password started a session" if runtime.sessions.start(user: user, method: :password)
        locked_attempt = runtime.sessions.authenticate(identifier: user.email_address, password: current_password) do
          runtime.authenticate_password(identifier: user.email_address, password: current_password)
        end
        abort "correct password bypassed the automatic lock" if locked_attempt
        runtime.accounts.issue(identifier: user.email_address, purpose: :reset_password)
        proof = AddAuthAccountToken.where(user_id: user.id, purpose: "reset_password").order(:created_at).last
        token = runtime.accounts.claim_delivery(digest: proof.digest).fetch(:token)
        abort "reset during lock failed" unless runtime.accounts.consume(token: token, purpose: :reset_password, password: "post-lock-password").success?
        abort "reset did not clear the automatic lock" unless user.reload.locked_at.nil? && user.add_auth_locked_until.nil? && user.failed_attempts == 0
        relogin = runtime.sessions.authenticate(identifier: user.email_address, password: "post-lock-password") do
          runtime.authenticate_password(identifier: user.email_address, password: "post-lock-password")
        end
        abort "password sign-in after reset failed" unless relogin

        # Sign-out-everywhere retires a pending address-change proof as well.
        elevation = runtime.elevate_password(user: user, session: relogin.session, purpose: :change_email,
          password: "post-lock-password", ip: "127.0.0.1", challenge_token: nil)
        abort "change-email elevation failed" unless elevation.success?
        abort "change email failed" unless runtime.accounts.change_email(user: user, session: elevation.session, identifier: "pending-move@example.test").success?
        pending_change = AddAuthAccountToken.where(user_id: user.id, purpose: "confirm").order(:created_at).last
        change_token = runtime.accounts.claim_delivery(digest: pending_change.digest).fetch(:token)
        signed_out = runtime.revoke_all(user: user, session: elevation.session, password: "post-lock-password", ip: "127.0.0.1", challenge_token: nil)
        abort "sign out everywhere failed" unless signed_out.success?
        abort "pending address change survived sign out everywhere" unless pending_change.reload.revoked_at
        abort "revoked address change still confirms" if runtime.accounts.consume(token: change_token, purpose: :confirm).success?
        abort "address moved after sign out everywhere" unless user.reload.email_address == "raced@example.test"
        puts "registration/proof/reset/password-lock races verified"
      RUBY
      expect(concurrency_output).to include("registration/proof/reset/password-lock races verified")

      # A pending address change holds its claim only while its proof is live.
      claim_output = host.runner(<<~RUBY)
        require "add_auth/rails/maintenance"
        ActiveJob::Base.queue_adapter = :test
        runtime = AddAuth::Rails::Runtime
        lifecycle = runtime.accounts
        make = lambda do |email|
          account = User.create!(email_address: email, password: "claim-holder-password", confirmed_at: Time.current, add_auth_authority: "add_auth")
          grant = runtime.sessions.start(user: account, method: :password)
          elevated = runtime.elevate_password(user: account, session: grant.session, purpose: :change_email,
            password: "claim-holder-password", ip: "127.0.0.1", challenge_token: nil)
          abort "claim holder elevation failed" unless elevated.success?
          [account, elevated.session]
        end
        holder, holder_session = make.call("claim-holder@example.test")
        other, other_session = make.call("claim-other@example.test")
        proofs = -> { AddAuthAccountToken.count }

        # A taken address answers as a free one does and issues nothing.
        before = proofs.call
        taken = lifecycle.change_email(user: holder, session: holder_session, identifier: other.email_address)
        abort "taken address was disclosed" unless taken.success? && taken.strategy == :account_request
        abort "taken address issued proof or changed state" unless proofs.call == before && holder.reload.unconfirmed_email.nil? &&
          AddAuthAddressClaim.where(user_id: holder.id, state: "pending").none?

        # A live proof holds the address against another account and a registration.
        abort "address change failed" unless lifecycle.change_email(user: holder, session: holder_session, identifier: "wanted@example.test").success?
        proof = AddAuthAccountToken.where(user_id: holder.id, purpose: "confirm").order(:created_at).last
        before = proofs.call
        abort "held address reported differently" unless lifecycle.change_email(user: other, session: other_session, identifier: "wanted@example.test").success?
        lifecycle.register(identifier: "wanted@example.test", password: "wanted-owner-password")
        abort "live claim was not honoured" unless proofs.call == before && !User.exists?(email_address: "wanted@example.test") &&
          AddAuthAddressClaim.where(user_id: holder.id, state: "pending").count == 1

        # Once the proof has expired the claim holds nothing: the owner can register.
        proof.update_columns(expires_at: 1.minute.ago)
        abort "expired claim still blocked the owner" unless lifecycle.register(identifier: "wanted@example.test", password: "wanted-owner-password").success? &&
          User.exists?(email_address: "wanted@example.test")
        abort "released claim survived" if AddAuthAddressClaim.where(user_id: holder.id, state: "pending").exists?
        owner = User.find_by!(email_address: "wanted@example.test")
        abort "owner claim missing" unless AddAuthAddressClaim.find_by!(user_id: owner.id).state == "current"

        # A fresh proof for the lost address is not issued, and the old one cannot confirm.
        before = proofs.call
        abort "lost address request was disclosed" unless lifecycle.issue(identifier: holder.email_address, purpose: :confirm).success?
        abort "proof issued for an address another account owns" unless proofs.call == before
        abort "address moved to a lost claim" unless holder.reload.email_address == "claim-holder@example.test"

        # Entering the current address withdraws the pending change.
        abort "withdrawal failed" unless lifecycle.change_email(user: holder, session: holder_session, identifier: holder.email_address).success?
        abort "pending address survived withdrawal" unless holder.reload.unconfirmed_email.nil?

        # The maintenance pass releases a claim nobody has asked for again, and the job runs the same pass.
        abort "second change failed" unless lifecycle.change_email(user: other, session: other_session, identifier: "abandoned@example.test").success?
        abandoned = AddAuthAccountToken.where(user_id: other.id, purpose: "confirm").order(:created_at).last
        abort "maintenance omitted address claims" unless AddAuth::Rails::Maintenance.call.key?(:address_claims_released)
        abort "live claim released by maintenance" unless AddAuthAddressClaim.where(user_id: other.id, state: "pending").exists?
        abandoned.update_columns(expires_at: 1.minute.ago)
        events = []
        ActiveSupport::Notifications.subscribed(->(*, payload) { events << payload }, "maintenance.add_auth") { AddAuth::MaintenanceJob.perform_now }
        abort "maintenance did not release the stale claim" unless events.last.fetch(:address_claims_released) == 1 &&
          AddAuthAddressClaim.where(user_id: other.id, state: "pending").none?
        abort "current claims were touched" unless AddAuthAddressClaim.where(state: "current").count >= 1

        # The endpoint spends a budget per account before it runs.
        AddAuth.configuration.rate_limit_store = ActiveSupport::Cache::MemoryStore.new
        client = ActionDispatch::Integration::Session.new(Rails.application)
        client.post "/session", params: {email_address: other.email_address, password: "claim-holder-password"}
        abort "claim client sign-in failed" unless client.response.status == 303
        statuses = Array.new(6) { client.post "/account/email", params: {email_address: "budget@example.test"}; client.response.status }
        abort "address change budget missing: \#{statuses.inspect}" unless statuses == [303, 303, 303, 303, 303, 429] && client.response.headers["Retry-After"] == "300"
        puts "address claim lifetime, disclosure, withdrawal, maintenance and budget verified"
      RUBY
      expect(claim_output).to include("address claim lifetime, disclosure, withdrawal, maintenance and budget verified")

      # Real Chrome exercises CSRF, no-JS forms, Turbo navigation and both layouts.
      browser_output = host.runner(<<~RUBY)
        require #{File.expand_path("../support/browser", __dir__).inspect}
        ActionController::Base.allow_forgery_protection = true
        ActiveJob::Base.queue_adapter = :inline
        %i[turbo html no_js].each do |mode|
          AddAuth.configuration.turbo_enabled = mode == :turbo
          driver = mode == :no_js ? :add_auth_no_js : :add_auth_chrome
          browser = Capybara::Session.new(driver, Rails.application)
          # The address owner did not register: they replace the password.
          squatted = "squatted-\#{mode}@example.test"
          raise "squatted registration failed" unless AddAuth::Rails::Runtime.accounts.register(identifier: squatted, password: "squatters-password").success?
          message = ActionMailer::Base.deliveries.reverse.find { |mail| mail.to == [squatted] }
          browser.visit URI.parse(message.body.decoded.scan(%r{https://[^[:space:]<>]+}).first).request_uri
          raise "replacement form missing" unless browser.has_css?("h2", text: "Didn’t create this account?")
          browser.fill_in "add_auth-new-password", with: "short"
          browser.click_button "Set a new password and confirm"
          raise "weak replacement was not refused in place" unless browser.has_css?("[role=alert]") && browser.has_field?("add_auth-new-password")
          browser.fill_in "add_auth-new-password", with: "owners-new-password"
          browser.click_button "Set a new password and confirm"
          raise "address owner could not replace the password" unless browser.has_css?("h1", text: "Sign in") && browser.has_current_path?("/sign-in")
          owner = User.find_by!(email_address: squatted)
          raise "squatter's password survived" if owner.authenticate("squatters-password") || !owner.authenticate("owners-new-password") || !owner.confirmed_at
          email = "ui-\#{mode}@example.test"
          browser.visit "/account/sign-up"
          raise "form missing" unless browser.has_css?("h1", text: "Create an account")
          raise "Turbo loaded in HTML mode" if mode == :html && browser.evaluate_script("typeof window.Turbo") != "undefined"
          browser.fill_in "Email address", with: email
          browser.fill_in "New password", with: "browser-tested-password"
          browser.click_button "Create account"
          raise "registration navigation failed" unless browser.has_css?("h1", text: "Check your email")
          message = ActionMailer::Base.deliveries.reverse.find { |mail| mail.to == [email] }
          link = URI.parse(message.body.decoded.scan(%r{https://[^[:space:]<>]+}).first)
          browser.visit link.request_uri
          browser.fill_in "current_password", with: "not-the-password"
          browser.click_button "Confirm this email address"
          raise "wrong password was not refused in place" unless browser.has_css?("[role=alert]", text: "Enter this account’s password") && browser.has_field?("current_password")
          browser.fill_in "current_password", with: "browser-tested-password"
          browser.click_button "Confirm this email address"
          raise "confirmation navigation failed" unless browser.has_css?("h1", text: "Sign in")
          browser.current_window.resize_to(390, 844)
          browser.visit "/account/requests/reset_password"
          raise "reset form missing" unless browser.has_css?("h1", text: "Reset your password")
          if driver == :add_auth_chrome
            raise "narrow overflow" unless browser.evaluate_script("document.documentElement.scrollWidth <= window.innerWidth")
          end
          browser.fill_in "Email address", with: email
          browser.click_button "Send account link"
          raise "reset request navigation failed" unless browser.has_css?("h1", text: "Check your email")
          message = ActionMailer::Base.deliveries.reverse.find { |mail| mail.to == [email] && mail.subject == "Choose a new password" }
          browser.visit URI.parse(message.body.decoded.scan(%r{https://[^[:space:]<>]+}).first).request_uri
          browser.fill_in "New password", with: "browser-reset-password"
          browser.click_button "Choose a new password"
          raise "reset completion failed" unless browser.has_css?("h1", text: "Sign in")
          raise "reset redirect retained the proof URL" unless browser.has_current_path?("/sign-in")
          browser.fill_in "Email address", with: email
          browser.fill_in "Password", with: "browser-reset-password"
          browser.within("#add_auth-password-form") { browser.check "Keep me signed in on this browser" }
          browser.click_button "Sign in with password"
          raise "reset password sign-in failed" unless browser.has_text?("Signed in") && browser.has_current_path?("/")
          remembered = Session.where(user_id: User.find_by!(email_address: email).id).order(:id).last
          raise "remembered browser choice lost" unless remembered.remembered && remembered.idle_timeout == 7 * 86_400 &&
            (remembered.expires_at - remembered.authenticated_at).round == 14 * 86_400
          cookie = browser.driver.browser.manage.cookie_named("session_id")
          raise "cookie and server expiry diverged" unless (cookie[:expires].to_f - remembered.expires_at.to_f).abs < 2
          browser.visit "/account/email"
          changed_email = "updated-ui-\#{mode}@example.test"
          browser.fill_in "New email address", with: changed_email
          browser.click_button "Send confirmation link"
          raise "email change skipped step-up" unless browser.has_css?("h1", text: "Verify it’s you")
          browser.fill_in "Current password", with: "wrong-password"
          browser.click_button "Verify with password"
          raise "reauthentication error missing" unless browser.has_css?('[role="alert"]')
          raise "reauthentication failure was not counted" unless User.find_by!(email_address: email).reload.failed_attempts == 1
          browser.fill_in "Current password", with: "browser-reset-password"
          browser.click_button "Verify with password"
          raise "email review missing" unless browser.has_css?("h1", text: "Change your email")
          browser.fill_in "New email address", with: changed_email
          browser.click_button "Send confirmation link"
          raise "pending address changed current login" unless browser.has_css?("h1", text: "Check your email") && User.exists?(email_address: email)
          message = ActionMailer::Base.deliveries.reverse.find { |mail| mail.to == [changed_email] }
          browser.visit URI.parse(message.body.decoded.scan(%r{https://[^[:space:]<>]+}).first).request_uri
          browser.click_button "Confirm this email address"
          raise "reconfirmation did not sign out" unless browser.has_css?("h1", text: "Sign in")
          raise "confirmation redirect retained the proof URL" unless browser.has_current_path?("/sign-in")
          browser.fill_in "Email address", with: changed_email
          browser.fill_in "Password", with: "browser-reset-password"
          browser.click_button "Sign in with password"
          raise "new address sign-in failed" unless browser.has_current_path?("/")
          browser.visit "/account/password"
          browser.fill_in "New password", with: "browser-changed-password"
          browser.click_button "Change password"
          raise "password change skipped step-up" unless browser.has_css?("h1", text: "Verify it’s you")
          browser.fill_in "Current password", with: "browser-reset-password"
          browser.click_button "Verify with password"
          raise "password review missing" unless browser.has_css?("h1", text: "Change your password")
          browser.fill_in "New password", with: "browser-changed-password"
          browser.click_button "Change password"
          raise "password update did not sign out" unless browser.has_css?("h1", text: "Sign in")
          account = User.find_by!(email_address: changed_email).reload
          raise "password update invalid" unless account.authenticate("browser-changed-password") && !account.authenticate("browser-reset-password")
          browser.fill_in "Email address", with: changed_email
          browser.fill_in "Password", with: "browser-changed-password"
          browser.click_button "Sign in with password"
          raise "changed password sign-in failed" unless browser.has_text?("Signed in")
          browser.visit "/account/delete"
          browser.click_button "Delete my account"
          raise "deletion skipped fresh proof" unless browser.has_css?("h1", text: "Verify it’s you")
          browser.fill_in "Current password", with: "browser-changed-password"
          browser.click_button "Verify with password"
          raise "deletion final confirmation missing" unless browser.has_css?("h1", text: "Delete your account")
          raise "reauthentication deleted the account" unless User.exists?(account.id)
          browser.click_button "Delete my account"
          raise "deletion navigation failed" unless browser.has_css?("h1", text: "Sign in")
          raise "deleted account retained" if User.uncached { User.exists?(account.id) }
          raise "deleted account retained sessions" if Session.where(user_id: account.id).exists?
          browser.quit
        end
        puts "Chrome Turbo/HTML/no-JS account journeys verified"
      RUBY
      expect(browser_output).to include("Chrome Turbo/HTML/no-JS account journeys verified")
    ensure
      host&.cleanup
    end
  end
end
