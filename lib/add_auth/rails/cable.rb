# frozen_string_literal: true

module AddAuth
  module Rails
    # What the session upgrade generator rewrites in the stock Action Cable
    # connection, and what the doctor looks for. One definition for both.
    module Cable
      PATH = "app/channels/application_cable/connection.rb"
      # Rails' authentication generator looks the session up by the id the
      # cookie held. After the upgrade the cookie holds a bearer, so this
      # lookup finds nothing and every WebSocket is refused.
      STOCK_LOOKUP = "Session.find_by(id: cookies.signed[:session_id])"
      RESUME = "AddAuth::Rails.resume_session(cookies)"

      def self.source(root)
        file = File.join(root.to_s, PATH)
        File.read(file) if File.file?(file)
      end

      def self.stock?(root) = source(root).to_s.include?(STOCK_LOOKUP)
    end
  end
end
