# frozen_string_literal: true

require "securerandom"

module DevisePoppy
  def self.browser_session_endpoint(path, store:, scope: :user)
    unless path.is_a?(String) && path.match?(%r{\A/(?:[^/?#\s]+/)*[^/?#\s]+\z})
      raise ArgumentError, "Expected an absolute join path"
    end

    raise ArgumentError, "Expected a Devise scope symbol" unless scope.is_a?(Symbol) && scope.name.match?(/\A\w+\z/)

    config = Rails.application.config
    joins = config.devise_poppy_joins
    raise ArgumentError, "Register browser sessions in an initializer" if joins.frozen?
    if joins.key?(path) || joins.values.any? { |endpoint| endpoint.scope == scope }
      raise ArgumentError, "Duplicate join path or Devise scope"
    end
    # Devise creates its mappings when Rails draws routes, after initializers.
    config.after_routes_loaded do
      raise ArgumentError, "Unknown Devise scope: #{scope}" unless Devise.mappings.key?(scope)
    end
    joins[path] = BrowserSession::Endpoint.new(scope, store)
  end

  class BrowserSession
    Grant = Data.define(:token, :expires_at, :signed_in) do
      def valid?
        token.is_a?(String) && token.present? && expires_at.is_a?(Time) &&
          expires_at > Time.now && [true, false].include?(signed_in)
      end
    end
    JOIN = "__Host-poppy_join"
    SESSION = "__Host-poppy_session"
    COOKIE = { path: "/", secure: true, httponly: true, same_site: :strict }.freeze

    Endpoint = Data.define(:scope, :source, :join_cookie, :session_cookie) do
      def initialize(scope:, source:)
        suffix = scope == :user ? "" : "_#{scope}"
        super(scope:, source:, join_cookie: "#{JOIN}#{suffix}".freeze, session_cookie: "#{SESSION}#{suffix}".freeze)
      end

      def store = source.respond_to?(:call) ? source.call : source
    end

    Warden::Manager.before_logout do |_, warden, options|
      logout = warden.env["devise_poppy.logout"]
      logout&.delete(options[:scope])&.call
    end

    def initialize(app, joins)
      @app = app
      @joins = joins
    end

    def call(env)
      endpoint = @joins[env["PATH_INFO"]]
      warden = env["warden"]
      return @app.call(env) unless warden && (endpoint || env["HTTP_COOKIE"]&.include?(SESSION))

      request = warden.request
      return join(request, endpoint) if endpoint
      return @app.call(env) unless request.ssl?

      # Devise checks for an existing login before controller filters on sign-out.
      resume(warden)
      status, headers, body = @app.call(env)
      if env["devise_poppy.expired"]
        headers = headers.merge("cache-control" => "private, no-store")
        env["devise_poppy.expired"].each { |key| Rack::Utils.delete_cookie_header!(headers, key, COOKIE) }
      end
      [status, headers, body]
    ensure
      # Devise's bypass_sign_in writes straight to the serializer after an account update.
      env["devise_poppy.sessions"]&.each do |scope, session|
        serializer = warden.session_serializer
        serializer.delete(scope) if session.user && serializer.stored?(scope)
      end
    end

    private

    def resume(warden)
      env = warden.env
      @joins.each_value do |entry|
        token = warden.request.cookies[entry.session_cookie]
        next if token.blank?

        store = entry.store
        session = store.lookup(token)
        next unless session

        scope = entry.scope
        (env["devise_poppy.sessions"] ||= {})[scope] = session
        env["devise_poppy.session"] = session if @joins.one? || scope == :user
        next unless session.user

        (env["devise_poppy.logout"] ||= {})[scope] = lambda do
          store.revoke(token)
          (env["devise_poppy.expired"] ||= []) << entry.session_cookie
        end
        env["devise.skip_storage"] = true
        warden.set_user(session.user, scope: scope, store: false, event: :fetch)
      end
    end

    def join(request, endpoint)
      headers = {
        "cache-control" => "no-store",
        "content-type" => "text/html; charset=utf-8",
        "content-security-policy" => "default-src 'none'; frame-ancestors 'none'; form-action 'self'",
        "cross-origin-opener-policy" => "same-origin"
      }
      # CookieStore renews expire_after cookies even when the session wasn't changed.
      request.session_options[:skip] = true
      return [400, headers, ["HTTPS required"]] unless request.ssl?

      return challenge(request, headers, endpoint) if request.get?
      return [405, headers.merge("allow" => "GET, POST"), []] unless request.post?

      # Rack params also accepts query-string codes, which must never authorize a join.
      code = request.POST["code"] if request.media_type == "application/x-www-form-urlencoded"
      binding = request.cookies[endpoint.join_cookie]
      store = endpoint.store
      grant = store.consume(code: code, binding: binding) if code.is_a?(String) && !code.empty?
      unless binding && !binding.empty? && grant.is_a?(Grant) && grant.valid?
        return [400, headers, ["Invalid or expired code"]]
      end

      previous = request.cookies[endpoint.session_cookie]
      store.revoke(previous) if previous && previous != grant.token
      if grant.signed_in
        request.session_options[:skip] = false
        replace_login(request, headers, endpoint)
      end
      Rack::Utils.delete_cookie_header!(headers, endpoint.join_cookie, COOKIE)
      Rack::Utils.set_cookie_header!(headers, endpoint.session_cookie, COOKIE.merge(value: grant.token, expires: grant.expires_at))
      [303, headers.merge("location" => "/"), []]
    rescue ActionController::BadRequest
      [400, headers, ["Invalid form"]]
    end

    def challenge(request, headers, endpoint)
      case DevisePoppy.precondition_status(request.env)
      when 412 then return [412, headers, ["Precondition failed"]]
      when 304 then return [304, { "cache-control" => "no-store" }, []]
      end
      code = SecureRandom.urlsafe_base64(32)
      binding = SecureRandom.urlsafe_base64(32)
      endpoint.store.issue(code: code, binding: binding, expires_at: Time.now + 60)
      Rack::Utils.set_cookie_header!(headers, endpoint.join_cookie, COOKIE.merge(value: binding, max_age: 60))
      form = <<~HTML
        <!doctype html><title>Connecting</title>
        <form method="post"><input type="hidden" name="code" value="#{code}"><button>Continue</button></form>
      HTML
      [200, headers, [form]]
    end

    def replace_login(request, headers, endpoint)
      warden = request.env.fetch("warden")
      active = Devise.mappings.keys.select { |scope| warden.user(scope: scope, run_callbacks: false) }
      warden.logout(*active) unless active.empty?
      request.reset_session

      @joins.each_value do |other|
        next if other.equal?(endpoint)
        token = request.cookies[other.session_cookie]
        next unless token

        other.store.revoke(token)
        Rack::Utils.delete_cookie_header!(headers, other.session_cookie, COOKIE)
      end
      Devise.mappings.each do |scope, mapping|
        model = mapping.to
        next unless model.respond_to?(:rememberable_options)

        options = Devise::Controllers::Rememberable.cookie_values.merge(model.rememberable_options)
        key = (options.delete(:key) || "remember_#{scope}_token").to_s
        next if request.cookie_jar.deleted?(key, options)
        # CookieJar#delete ignores cookies withheld by a narrower path than the join URL.
        Rack::Utils.delete_cookie_header!(headers, key, options)
      end
    end
  end
end
