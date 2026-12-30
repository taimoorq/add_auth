# frozen_string_literal: true

require "rails_helper"
require "timeout"
require "add_auth/testing"

RSpec.describe "Session resume", database: true do
  let!(:user) { User.create!(email_address: "person@example.test", password: "correct-password") }
  let(:store) { AddAuth::Rails::Stores::Sessions.new(user_model: User, session_model: Session) }
  let(:now) { Time.now.change(usec: 0) }
  let(:clock) { double(now: now) }
  let(:service) do
    AddAuth::Core::Sessions.new(store: store, digest: AddAuth.configuration.session_token_digest,
      eligible: ->(_) { true }, clock: clock, legacy_bridge_until: now + 600)
  end

  def statements
    seen = []
    ActiveSupport::Notifications.subscribed(->(*, payload) { seen << payload[:sql] unless payload[:name] == "SCHEMA" }, "sql.active_record") { yield }
    seen
  end

  it "reads the session and its account, with no transaction, lock or write" do
    grant = service.start(user: user, method: :password)
    resumed = nil
    sql = statements { resumed = service.resume(signed_value: grant.bearer) }
    expect(resumed.session.id).to eq(grant.session.id)
    expect(sql.length).to eq(2)
    expect(sql).to all(start_with("SELECT"))
    expect(sql.join("\n")).not_to match(/FOR UPDATE|SAVEPOINT|BEGIN|UPDATE/i)
  end

  it "touches last_seen_at with one conditional statement, at most once a minute" do
    grant = service.start(user: user, method: :password)
    allow(clock).to receive(:now).and_return(now + 61)
    resumed = nil
    sql = statements { resumed = service.resume(signed_value: grant.bearer) }
    writes = sql.grep(/\AUPDATE/)
    expect(writes.length).to eq(1)
    expect(writes.first).to include("sessions", "last_seen_at <=", "revoked_at")
    expect(sql.join("\n")).not_to match(/FOR UPDATE|SAVEPOINT|BEGIN|"users" SET/i)
    expect(resumed.session.last_seen_at).to eq(now + 61)
    expect(resumed.session.changed?).to be(false)
    expect(grant.session.reload.last_seen_at).to eq(now + 61)
    expect(statements { service.resume(signed_value: grant.bearer) }.grep(/\AUPDATE/)).to be_empty
  end

  it "leaves a session alone when it was retired or already touched after the read" do
    grant = service.start(user: user, method: :password)
    stale = Session.find(grant.session.id)
    Session.where(id: stale.id).update_all(last_seen_at: now + 90)
    store.touch(stale, at: now + 120, stale_before: now + 60)
    expect(Session.find(stale.id).last_seen_at).to eq(now + 90)
    Session.where(id: stale.id).update_all(last_seen_at: now, revoked_at: now + 100)
    store.touch(stale, at: now + 120, stale_before: now + 60)
    expect(Session.find(stale.id).last_seen_at).to eq(now)
    expect(stale.last_seen_at).to eq(now)
  end

  it "sees a revocation and an ineligible account on the next read" do
    grant = service.start(user: user, method: :password)
    refusing = AddAuth::Core::Sessions.new(store: store, digest: AddAuth.configuration.session_token_digest,
      eligible: ->(_) { false }, clock: clock)
    expect(refusing.resume(signed_value: grant.bearer)).to be_nil
    expect(service.resume(signed_value: grant.bearer)).to be_present
    service.revoke(session: grant.session)
    expect(service.resume(signed_value: grant.bearer)).to be_nil
  end

  it "keeps the account lock for the legacy cookie upgrade and skips it for callers that cannot write a cookie" do
    row = user.sessions.create!
    expect(statements { expect(service.resume(signed_value: row.id, upgrade: false)).to be_nil }.grep(/\A\s*(?:UPDATE|BEGIN|SAVEPOINT)\b/i)).to be_empty
    expect(row.reload.token_digest).to be_nil
    sql = statements { expect(service.resume(signed_value: row.id).bearer).to match(AddAuth::Core::Sessions::PATTERN) }
    expect(sql.join("\n")).to match(/BEGIN|SAVEPOINT/i)
    expect(row.reload.token_digest).to be_present
  end

  it "does not wait behind another transaction that holds the account row", if: User.connection.adapter_name == "PostgreSQL" do
    grant = service.start(user: user, method: :password)
    locked, release = Queue.new, Queue.new
    holder = Thread.new do
      User.connection_pool.with_connection do
        User.transaction do
          User.lock.find(user.id)
          locked << true
          release.pop
        end
      end
    end
    locked.pop
    resumed = Timeout.timeout(5) { service.resume(signed_value: grant.bearer) }
    expect(resumed.session.id).to eq(grant.session.id)
  ensure
    release << true
    holder&.join
  end

  it "resumes for code outside a controller from the cookie jar, writing no cookie" do
    jar = ActionDispatch::Request.new(Rails.application.env_config.dup).cookie_jar
    expect(AddAuth::Rails.resume_session(jar)).to be_nil
    grant = AddAuth::Rails::Runtime.sessions.start(user: user, method: :password)
    jar.signed[:session_id] = grant.bearer
    written = jar.instance_variable_get(:@set_cookies).dup
    expect(AddAuth::Rails.resume_session(jar).id).to eq(grant.session.id)
    expect(jar.instance_variable_get(:@set_cookies)).to eq(written)
    AddAuth::Rails::Runtime.sessions.revoke(session: grant.session)
    expect(AddAuth::Rails.resume_session(jar)).to be_nil
    jar.signed[:session_id] = "lk1:" + "a" * 43
    expect(AddAuth::Rails.resume_session(jar)).to be_nil
  end
end

RSpec.describe "Authentication inside Rails transactional tests", type: :request, database: true do
  self.use_transactional_tests = true

  let!(:user) { User.create!(email_address: "person@example.test", password: "correct-password") }
  let(:lock) { AddAuth::Rails::Stores::AccountLock }

  after { lock.test_transactions = nil }

  it "refuses to authenticate inside the test transaction until the suite opts in" do
    expect(User.connection.open_transactions).to eq(1)
    expect(User.connection.current_transaction).not_to be_joinable
    post "/session", params: {email_address: user.email_address, password: "correct-password"}
    expect(response).to have_http_status(503)
    AddAuth::Testing.transactional_tests!
    post "/session", params: {email_address: user.email_address, password: "correct-password"}
    expect(response).to have_http_status(303)
    get "/sessions"
    expect(response).to have_http_status(200)
    expect(Session.where(user_id: user.id, revoked_at: nil).count).to eq(1)
    expect(User.connection.open_transactions).to eq(1)
  end

  it "still refuses an application transaction around authentication" do
    AddAuth::Testing.transactional_tests!
    User.transaction do
      expect { AddAuth::Rails::Runtime.sessions.start(user: user, method: :password) }
        .to raise_error(AddAuth::Error, /own its transaction/)
    end
    expect(Session.count).to eq(0)
  end

  it "cannot be switched on in production" do
    allow(Rails.env).to receive(:production?).and_return(true)
    expect { AddAuth::Testing.transactional_tests! }.to raise_error(AddAuth::Error, /production/)
    expect(lock.test_transactions).to be_nil
  end
end
