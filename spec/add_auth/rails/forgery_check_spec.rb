# frozen_string_literal: true

require "add_auth/rails/forgery_check"

RSpec.describe AddAuth::Rails::ForgeryCheck do
  def controller(calls, split:)
    Class.new do
      include AddAuth::Rails::ForgeryCheck

      define_method(:verify_authenticity_token) { calls << :verify_authenticity_token }
      define_method(:verify_request_for_forgery_protection) { calls << :verify_request_for_forgery_protection } if split
      private :verify_authenticity_token
      private :verify_request_for_forgery_protection if split

      def check = add_auth_verify_forgery_protection
    end.new
  end

  it "runs the one Rails check where the framework verifies in a single step" do
    calls = []
    controller(calls, split: false).check
    expect(calls).to eq(%i[verify_authenticity_token])
  end

  it "records the marker and then verifies where Rails splits the check" do
    calls = []
    controller(calls, split: true).check
    expect(calls).to eq(%i[verify_authenticity_token verify_request_for_forgery_protection])
  end
end
