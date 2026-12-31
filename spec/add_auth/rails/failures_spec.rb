# frozen_string_literal: true

require "rails_helper"
require "logger"
require "stringio"
require_relative "../../support/error_reports"

RSpec.describe AddAuth::Rails::Failures do
  include AddAuthErrorReports

  def logged
    output = StringIO.new
    previous = Rails.logger
    Rails.logger = ActiveSupport::Logger.new(output)
    yield
    output.string
  ensure
    Rails.logger = previous
  end

  it "reports a failure once, with AddAuth's context and no foreign message in the log" do
    foreign = RuntimeError.new("redis://user:store-secret@cache.internal refused")
    log = nil
    reports = error_reports do
      log = logged do
        2.times { described_class.report(foreign, source: "add_auth.rate_limit", action: "create") }
        described_class.report(AddAuth::Error.new("rate limit store must support atomic increment"), source: "add_auth.request")
      end
    end
    expect(reports.map { |row| row[:error].class }).to eq([RuntimeError, AddAuth::Error])
    expect(reports.first).to include(handled: true, severity: :error, source: "add_auth.rate_limit", context: include(action: "create"))
    expect(log).to include("[add_auth] add_auth.rate_limit: RuntimeError\n")
    expect(log).to include("[add_auth] add_auth.request: AddAuth::Error: rate limit store must support atomic increment")
    expect(log).not_to include("store-secret")
  end

  it "replaces a store failure with a causeless AddAuth error that is not reported twice" do
    foreign = RuntimeError.new("connection refused")
    raised = nil
    reports = error_reports do
      raised = begin
        described_class.replace(foreign, "rate limit store unavailable", source: "add_auth.rate_limit")
      rescue AddAuth::Error => error
        error
      end
      described_class.report(raised, source: "add_auth.request")
    end
    expect(raised.message).to eq("rate limit store unavailable")
    expect(raised.cause).to be_nil
    expect(reports.map { |row| row[:error] }).to eq([foreign])
  end

  it "lets an AddAuth error raised underneath keep its own message" do
    specific = AddAuth::Error.new("rate limit store must support atomic increment")
    expect { described_class.replace(specific, "rate limit store unavailable", source: "add_auth.rate_limit") }.to raise_error(specific)
  end
end
