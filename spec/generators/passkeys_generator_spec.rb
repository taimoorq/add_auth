# frozen_string_literal: true

require "rails_helper"
require_relative "../support/isolated_host"

RSpec.describe "Passkey generator and email-link sign-in" do
  it "leaves email-link sign-in off when asked, and says so when it turns it on" do
    Dir.mktmpdir("add-auth-passkey-option-") do |directory|
      host = IsolatedHost.new(directory)
      host.install(IsolatedHost.candidate(directory), label: "candidate")
      host.run("generate", "authentication")
      initializer = File.join(host.root, "config/initializers/add_auth.rb")

      # A connection the host has rewritten is left alone and pointed out.
      cable = File.join(host.root, "app/channels/application_cable/connection.rb")
      custom = File.read(cable).sub("Session.find_by(id: cookies.signed[:session_id])", "Session.find_signed(cookies[:session_id])")
      File.write(cable, custom)

      output = host.run("generate", "add_auth:passkeys", "--no-email-link")
      expect(File.read(cable)).to eq(custom)
      expect(output).to include("Review app/channels/application_cable/connection.rb")
      expect(output).to include("AddAuth::Rails.resume_session(cookies)")
      expect(File.read(initializer)).to match(/^\s*config\.email_link\.enabled = false$/)
      expect(File.read(initializer)).to match(/^\s*config\.passkeys\.enabled = true$/)
      expect(output).to include("Email-link sign-in was left as configured")
      expect(output).not_to include("is now enabled too")

      output = host.run("generate", "add_auth:passkeys")
      expect(File.read(initializer)).to match(/^\s*config\.email_link\.enabled = true$/)
      expect(output).to include("email-link sign-in is now enabled too")
    end
  end
end
