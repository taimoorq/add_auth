# frozen_string_literal: true

namespace :add_auth do
  desc "Read-only Devise inventory in an isolated local test/development host"
  task devise_preflight: :environment do
    require "json"
    require "add_auth/rails/migration/effective_inventory"
    begin
      report = AddAuth::Rails::Migration::EffectiveInventory.new.call
      puts JSON.pretty_generate(report)
      abort "Inventory is incomplete; resolve the reported bounds before migration." unless report.dig(:facts, :complete)
    rescue
      # Host exception text may contain query values or secret configuration.
      abort "Effective inventory failed. Use an isolated local Devise host with one SQLite/PostgreSQL pool and no surrounding transaction."
    end
  end

  desc "Check installed AddAuth authentication, delivery and maintenance wiring"
  task doctor: :environment do
    require "add_auth/rails/doctor"
    doctor = AddAuth::Rails::Doctor.new
    problems = doctor.call
    Array(doctor.ejections).each do |entry|
      puts "Customized: #{entry[:path]}" if entry[:customized]
      puts entry[:diff] if entry[:diff]
    end
    puts problems.empty? ? "AddAuth configuration checks passed." : problems.join("\n")
    abort "AddAuth configuration needs attention" if problems.any?
  end

  desc "Run bounded delivery recovery and retention; schedule at least every minute"
  task deliver_pending: :environment do
    require "add_auth/rails/maintenance"
    AddAuth::Rails::Maintenance.call
  end
end
