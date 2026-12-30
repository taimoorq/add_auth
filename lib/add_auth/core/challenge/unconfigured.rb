# frozen_string_literal: true

module AddAuth
  module Core
    module Challenge
      # Stands in for a provider whose keys are absent. Every verification is
      # unavailable, so a guarded action fails the way the host configured an
      # outage to fail. The generated initializer installs it during an image
      # build, which boots production with no runtime environment.
      class Unconfigured < Base
        def site_key = nil
        def script_url = nil
        def stimulus_controller = nil

        def verify(token:, remote_ip:, action:)
          Verification.new(status: :unavailable, reason: :unconfigured)
        end
      end
    end
  end
end
