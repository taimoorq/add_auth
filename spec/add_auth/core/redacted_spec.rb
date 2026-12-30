# frozen_string_literal: true

require "spec_helper"
require "json"
require "pp"
require "add_auth/core/native_authentication"
require "add_auth/core/mobile_handoffs"

RSpec.describe AddAuth::Core::Redacted do
  secrets = {
    AddAuth::Core::Sessions::Grant => {session: :row, bearer: "lk1:bearer-secret"},
    AddAuth::Core::NativeAuthentication::Challenge => {id: "challenge-id-secret", nonce: "nonce-secret", expires_at: Time.at(0)},
    AddAuth::Core::MobileHandoffs::Handoff => {code: "ah1:code-secret", state: "state-secret", callback: "app://callback-secret"}
  }

  secrets.each do |type, attributes|
    it "keeps #{type.name.split("::").last} values out of every implicit rendering" do
      value = type.new(**attributes)
      rendered = [value.to_s, "in a log line: #{value}", value.inspect, PP.pp(value, +""), value.to_json, JSON.generate([value]),
        value.as_json.to_s, [value].inspect, {key: value}.inspect].join("\n")
      attributes.each_value { |secret| expect(rendered).not_to include(secret.to_s) unless secret == :row }
      expect(rendered).to include("[FILTERED]")
      attributes.each { |name, secret| expect(value.public_send(name)).to eq(secret) }
    end

    it "gives #{type.name.split("::").last} no struct-style bulk accessors" do
      value = type.new(**attributes)
      %i[to_h to_a deconstruct deconstruct_keys values each members].each { |name| expect(value).not_to respond_to(name) }
      expect(value).to be_frozen
    end
  end

  it "encodes a Result as its outcome only" do
    grant = AddAuth::Core::Sessions::Grant.new(session: :row, bearer: "lk1:bearer-secret")
    result = AddAuth::Result.success(user: :user_record, strategy: :password, session: :row, grant: grant, credential: grant)
    expect(result.as_json).to eq("success" => true, "strategy" => "password", "reason" => nil)
    expect(AddAuth::Result.failure(reason: :rate_limited).as_json).to eq("success" => false, "strategy" => nil, "reason" => "rate_limited")
    expect(result.inspect + result.to_s).not_to include("bearer-secret")
  end
end
