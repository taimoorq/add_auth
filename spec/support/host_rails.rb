# frozen_string_literal: true

# The Gemfile lines that give a throwaway host the same Rails the suite runs on.
# A released Rails is pinned by version. A Rails loaded from a checkout, such as
# the scheduled preview run against Rails main, is not an installed gem, so the
# host is pointed at that same checkout instead.
module AddAuthHostRails
  def self.gemfile_lines
    railties = Gem.loaded_specs.fetch("railties")
    checkout = File.dirname(railties.full_gem_path)
    return %(gem "rails", path: #{checkout.inspect}) if File.file?(File.join(checkout, "rails.gemspec"))
    lines = [%(gem "rails", "=#{railties.version}")]
    # Rails 8.0 cannot encode JSON with json 3, which Ruby 4.1 bundles. AddAuth
    # has carried this bound since 0.4.0. A host built on an older package names
    # it, as a Rails 8.0 application on Ruby 4.1 has to.
    lines << %(gem "json", "< 3.0") if railties.version < Gem::Version.new("8.1")
    lines.join("\n")
  end
end
