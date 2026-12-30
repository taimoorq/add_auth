# frozen_string_literal: true

# Collects what AddAuth hands to Rails' error reporter during a block.
module AddAuthErrorReports
  Collector = Struct.new(:reports) do
    def report(error, handled:, severity:, context:, source: nil)
      reports << {error: error, handled: handled, severity: severity, context: context, source: source}
    end
  end

  def error_reports
    collector = Collector.new([])
    Rails.error.subscribe(collector)
    yield
    collector.reports
  ensure
    Rails.error.unsubscribe(collector)
  end
end
