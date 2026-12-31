# frozen_string_literal: true

require "uri"
require "add_auth"

module AddAuth
  module Testing
    module_function

    def delivered_link(mail, purpose: :sign_in)
      path = {sign_in: "/sign-in/link", reauthentication: "/reauthenticate/link", recovery: "/recover/link"}.fetch(purpose)
      urls = mail.body.decoded.scan(%r{https?://[^\s<>]+}).filter_map do |text|
        uri = URI.parse(text)
        uri if uri.path == path && URI.decode_www_form(uri.query.to_s).to_h["token"]
      rescue URI::InvalidURIError, ArgumentError
        nil
      end
      raise ArgumentError, "expected exactly one #{purpose} link" unless urls.length == 1
      urls.first
    end

    # Rails' transactional tests wrap each test in one outer transaction and
    # roll it back afterwards. AddAuth refuses to authenticate inside an open
    # transaction, so a host suite calls this once from its test helper. It
    # accepts exactly that one test transaction; an application transaction
    # around authentication is still refused. Refused in production.
    def transactional_tests!
      if defined?(::Rails) && ::Rails.respond_to?(:env) && ::Rails.env.production?
        raise AddAuth::Error, "transactional test support cannot be enabled in production"
      end
      require "add_auth/rails/stores/account_lock"
      AddAuth::Rails::Stores::AccountLock.test_transactions = true
    end

    def with_virtual_authenticator(driver, **options)
      require "selenium-webdriver"
      defaults = {protocol: :ctap2, transport: :internal, resident_key: true, user_verification: true, user_verified: true}
      authenticator = driver.add_virtual_authenticator(Selenium::WebDriver::VirtualAuthenticatorOptions.new(**defaults, **options))
      yield authenticator
    ensure
      authenticator.remove! if authenticator&.valid?
    end
  end
end
