# frozen_string_literal: true

RSpec.describe AddAuth::Core::Intake do
  let(:digest) do
    AddAuth::Core::Digest::Hmac.new(salt: "intake", secret: "s" * 32)
  end
  let(:normalizer) { ->(value) { value.to_s.strip.downcase } }
  let(:limiter) { ->(key:, limit:) { true } }

  def intake(challenge:, policy: :closed, bypasses: [])
    described_class.new(digest: digest, normalizer: normalizer, limiter: limiter,
      challenge: challenge, challenge_on: [:sign_in], challenge_when_unavailable: policy,
      on_challenge_unavailable: ->(action:) { bypasses << action })
  end

  it "enforces a challenge configured with string action names" do
    guarded = described_class.new(digest: digest, normalizer: normalizer, limiter: limiter,
      challenge: AddAuth::Core::Challenge::Test.new(mode: :rejected), challenge_on: %w[sign_in])
    result = guarded.call(identifier: "person@example.test", ip: "192.0.2.1", action: :sign_in, challenge_token: "token")
    expect(result).to eq(:challenge_rejected)
  end

  it "spends one budget per client network and one per account for a signed-in action" do
    counts = Hash.new(0)
    counting = ->(key:, limit:) { (counts[key] += 1) <= limit }
    guarded = described_class.new(digest: digest, normalizer: normalizer, limiter: counting,
      challenge: AddAuth::Core::Challenge::Test.new, challenge_on: [])
    spend = ->(ip, account) { guarded.account(ip: ip, account_id: account, action: :change_email) }
    expect(Array.new(5) { |i| spend.call("192.0.2.#{i}", 7) }).to all(be(true))
    expect(spend.call("192.0.2.200", 7)).to eq(:rate_limited)
    expect(spend.call("192.0.2.200", 8)).to be(true)
    expect(Array.new(29) { |i| spend.call("2001:db8:1:2::#{i + 1}", 100 + i) }).to all(be(true))
    expect(spend.call("2001:db8:1:2::ffff", 500)).to be(true)
    expect(spend.call("2001:db8:1:2::abcd", 501)).to eq(:rate_limited)
    expect(counts.keys.join).not_to include("192.0.2", "2001:db8")
  end

  it "owns the action list, converts names and refuses unknown or malformed lists" do
    expect(described_class.challenge_actions(%w[sign_in register] + [:sign_in])).to eq(%i[sign_in register])
    expect(described_class.challenge_actions(Set[:provider])).to eq([:provider])
    expect(described_class.challenge_actions([])).to be_frozen
    expect { described_class.challenge_actions([:signin]) }.to raise_error(ArgumentError, /unknown challenge_on action :signin; available: sign_in/)
    ["sign_in", nil, {sign_in: true}, :sign_in].each do |value|
      expect { described_class.challenge_actions(value) }.to raise_error(ArgumentError, /list of actions/)
    end
    expect { described_class.challenge_actions([1, nil]) }.to raise_error(ArgumentError, /unknown challenge_on action/)
  end

  it "fails closed when the provider is unavailable" do
    bypasses = []
    result = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :unavailable), bypasses: bypasses).call(
      identifier: "Person@example.test", ip: "192.0.2.1", action: :sign_in, challenge_token: "token"
    )

    expect(result).to eq(:challenge_unavailable)
    expect(bypasses).to be_empty
  end

  it "requires an explicit open policy to proceed during an outage and records it" do
    bypasses = []
    result = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :unavailable), policy: :open,
      bypasses: bypasses).call(identifier: "Person@example.test", ip: "192.0.2.1", action: :sign_in, challenge_token: "token")

    expect(result).to eq("person@example.test")
    expect(bypasses).to eq([:sign_in])
  end

  it "never opens the gate for a rejected or missing token" do
    challenge = AddAuth::Core::Challenge::Test.new(mode: :rejected)
    result = intake(challenge: challenge, policy: :open).call(
      identifier: "Person@example.test", ip: "192.0.2.1", action: :sign_in, challenge_token: nil
    )

    expect(result).to eq(:challenge_rejected)
  end

  context "with counting budgets" do
    let(:counts) { Hash.new(0) }
    let(:limiter) { ->(key:, limit:) { (counts[key] += 1) <= limit } }
    let(:identifier_key) { digest.digest("identifier:person@example.test:sign_in") }

    it "stops at an exhausted IP budget without charging the target identifier" do
      gate = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :success))
      30.times { gate.call(identifier: "other-#{_1}@example.test", ip: "198.51.100.9", action: :sign_in, challenge_token: "t") }
      expect(gate.call(identifier: "Person@example.test", ip: "198.51.100.9", action: :sign_in, challenge_token: "t")).to eq(:rate_limited)
      expect(counts[identifier_key]).to eq(0)
    end

    it "does not let rejected or unavailable challenges from many addresses lock out the target" do
      rejected = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :rejected))
      unavailable = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :unavailable))
      20.times do |index|
        expect(rejected.call(identifier: "Person@example.test", ip: "203.0.113.#{index}", action: :sign_in)).to eq(:challenge_rejected)
        expect(unavailable.call(identifier: "Person@example.test", ip: "203.0.114.#{index}", action: :sign_in, challenge_token: "t")).to eq(:challenge_unavailable)
      end
      expect(counts[identifier_key]).to eq(0)
      passed = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :success))
      expect(passed.call(identifier: "Person@example.test", ip: "192.0.2.50", action: :sign_in, challenge_token: "t")).to eq("person@example.test")
    end

    it "charges the identifier only after the challenge passes and still bounds verified attempts" do
      passed = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :success))
      5.times { |index| expect(passed.call(identifier: "Person@example.test", ip: "192.0.2.#{index}", action: :sign_in, challenge_token: "t")).to eq("person@example.test") }
      expect(passed.call(identifier: "Person@example.test", ip: "192.0.2.99", action: :sign_in, challenge_token: "t")).to eq(:rate_limited)
    end

    it "shares one IP budget across an IPv6 /64 and keeps other networks apart" do
      gate = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :success))
      30.times { gate.call(identifier: "other-#{_1}@example.test", ip: "2001:db8:1:2::#{_1.to_s(16)}", action: :sign_in, challenge_token: "t") }
      expect(gate.call(identifier: "Person@example.test", ip: "2001:db8:1:2:ffff::1", action: :sign_in, challenge_token: "t")).to eq(:rate_limited)
      expect(counts[identifier_key]).to eq(0)
      expect(gate.call(identifier: "Person@example.test", ip: "2001:db8:1:3::1", action: :sign_in, challenge_token: "t")).to eq("person@example.test")
    end

    it "keeps a separate IP budget for each IPv4 address" do
      gate = intake(challenge: AddAuth::Core::Challenge::Test.new(mode: :success))
      31.times { gate.call(identifier: "other-#{_1}@example.test", ip: "198.51.100.9", action: :sign_in, challenge_token: "t") }
      expect(gate.call(identifier: "Person@example.test", ip: "198.51.100.10", action: :sign_in, challenge_token: "t")).to eq("person@example.test")
      expect(gate.call(identifier: "Person@example.test", ip: "::ffff:198.51.100.9", action: :sign_in, challenge_token: "t")).to eq(:rate_limited)
    end

    it "applies the network budget to anonymous requests" do
      gate = intake(challenge: AddAuth::Core::Challenge::Null.new)
      30.times { gate.anonymous(ip: "2001:db8:1:2::#{_1.to_s(16)}", action: :sign_in, budget: :passkey_options) }
      expect(gate.anonymous(ip: "2001:db8:1:2:abcd::9", action: :sign_in, budget: :passkey_options)).to eq(:rate_limited)
      expect(gate.anonymous(ip: "2001:db8:1:3::9", action: :sign_in, budget: :passkey_options)).to be(true)
    end

    it "passes the client address, not its network, to the challenge" do
      seen = []
      challenge = AddAuth::Core::Challenge::Test.new(mode: :success)
      allow(challenge).to receive(:verify).and_wrap_original do |original, **arguments|
        seen << arguments.fetch(:remote_ip)
        original.call(**arguments)
      end
      intake(challenge: challenge).call(identifier: "Person@example.test", ip: "2001:db8:1:2::7", action: :sign_in, challenge_token: "t")
      expect(seen).to eq(["2001:db8:1:2::7"])
    end

    it "keeps a separate anonymous budget apart from the challenge action" do
      gate = intake(challenge: AddAuth::Core::Challenge::Null.new)
      31.times { gate.anonymous(ip: "192.0.2.1", action: :sign_in, budget: :passkey_options) }
      expect(gate.anonymous(ip: "192.0.2.1", action: :sign_in, budget: :passkey_options)).to eq(:rate_limited)
      expect(gate.anonymous(ip: "192.0.2.1", action: :sign_in)).to be(true)
    end
  end

  it "rejects an unknown outage policy" do
    expect {
      intake(challenge: AddAuth::Core::Challenge::Null.new, policy: :maybe)
    }.to raise_error(ArgumentError, /closed or :open/)
  end
end
