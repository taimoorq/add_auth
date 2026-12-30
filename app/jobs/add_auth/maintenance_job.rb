# frozen_string_literal: true

require "add_auth/rails/maintenance"

module AddAuth
  # The same pass as the add_auth:deliver_pending task, for schedulers that
  # run jobs. It retries nothing itself: the next scheduled pass is the retry.
  class MaintenanceJob < ActiveJob::Base
    def perform = Rails::Maintenance.call
  end
end
