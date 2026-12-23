# frozen_string_literal: true

require "rails"
require "action_controller/railtie"
require "active_model"
require "devise-poppy"
require "rack/deflater"
require "minitest/autorun"
require "tmpdir"
require "rack/test"

class ApplicationController < ActionController::Base
  self.allow_forgery_protection = false
end

class ProfilesController < ApplicationController
  def update
    bypass_sign_in current_user, scope: :user
    head :no_content
  end
end

class User
  include ActiveModel::Model
  include ActiveModel::Validations::Callbacks
  extend ActiveModel::Callbacks
  define_model_callbacks :update
  extend Devise::Models
  devise :database_authenticatable, :rememberable, :trackable, rememberable_options: { key: "shop_remember" }

  attr_reader :id, :tracked
  attr_accessor :remember_created_at

  def initialize(id)
    @id = id
    @remember_created_at = Time.now
  end
  def self.serialize_into_session(user) = [user.id]
  def self.serialize_from_session(id) = new(id)
  def update_tracked_fields!(_request) = @tracked = true
  def persisted? = true
  def save(validate:) = true
end

class Admin < User
  self.rememberable_options = { key: "private_admin", path: "/private" }
end

class JoinStore
  Session = Data.define(:user, :scopes)
  attr_reader :codes, :sessions

  def initialize
    @codes = {}
    @sessions = {}
  end

  def issue(code:, binding:, expires_at:)
    codes[code] = { binding:, expires_at: }
  end

  def consume(code:, binding:)
    entry = codes.delete(code)
    return unless entry && entry[:binding] == binding && entry[:expires_at] > Time.now && entry[:authorized]

    token = SecureRandom.hex
    sessions[token] = Session.new(entry[:user], ["read"])
    DevisePoppy::BrowserSession::Grant.new(token, Time.now + 60, !!entry[:user])
  end

  def lookup(token) = sessions[token]
  def revoke(token) = sessions.delete(token)
end

class DiscoveryApp < Rails::Application
  STORE = JoinStore.new
  ADMIN_STORE = JoinStore.new

  config.eager_load = false
  config.enable_reloading = false
  config.action_dispatch.show_exceptions = :none
  config.secret_key_base = SecureRandom.hex(64)
  config.hosts = ["shop.example", "accounts.example"]
  config.session_store :cookie_store, key: "_shop", expire_after: 1.hour
  config.logger = Logger.new(nil)
  config.middleware.use Rack::Deflater
  config.middleware.move_after Rack::Deflater, Warden::Manager
end

Warden::Manager.before_logout do |user, warden, options|
  warden.env["test.logged_out"]&.store(options[:scope], user)
end

Dir.mktmpdir do |root|
  DiscoveryApp.config.root = root
  FileUtils.mkdir_p("#{root}/config/initializers")
  File.write("#{root}/config/poppy.yml", "shared:\n  organization:\n    name: Shop\n    domain: shop.example\n")
  File.write("#{root}/config/initializers/poppy.rb", <<~RUBY)
    Rails.application.config.devise_poppy = Rails.application.config_for(:poppy)
    DevisePoppy.browser_session_endpoint("/join", store: DiscoveryApp::STORE)
    DevisePoppy.browser_session_endpoint("/admin/join", store: -> { DiscoveryApp::ADMIN_STORE }, scope: :admin)
  RUBY
  File.write("#{root}/config/routes.rb", <<~RUBY)
    Rails.application.routes.draw do
      devise_for :users, only: :sessions
      devise_for :admins, only: :sessions
      patch "/profile", to: "profiles#update"
      get "/.well-known/oauth-protected-resource", constraints: { host: %w[shop.example accounts.example] },
          to: ->(_) { [200, { "content-type" => "application/json" }, ['{"app":true}']] }
      match "/.well-known/oauth-protected-resource", via: :options,
            to: ->(_) { [204, { "access-control-allow-methods" => "GET" }, []] }
      post "/login", to: ->(env) do
        env.fetch("warden").set_user(User.new(1), scope: :user)
        env.fetch("warden").set_user(Admin.new(3), scope: :admin)
        session = env.fetch("rack.session")
        session[:_csrf_token] = "old"
        session[:account_key] = "private"
        [200, {}, ["ok"]]
      end
      get "/state", to: ->(env) do
        session = env.fetch("rack.session")
        state = [session.id&.public_id, session[:_csrf_token], session[:account_key], env["warden"].user(:admin)&.id]
        [200, {}, [JSON.generate(state)]]
      end
      get "/admin/account", to: ->(env) do
        join = env.dig("devise_poppy.sessions", :admin)
        [200, {}, [JSON.generate([env["warden"].user(:admin)&.id, join&.scopes, env["devise_poppy.session"]&.user&.id])]]
      end
      get "/account", to: ->(env) do
        session = env["devise_poppy.session"]
        user = env.fetch("warden").user(:user)
        [200, {}, [JSON.generate([user&.id, session&.scopes])]]
      end
      match "*path", to: ->(_) { [200, { "content-type" => "text/html" }, ["SPA"]] }, via: :all
    end
  RUBY
  DiscoveryApp.initialize!
  DiscoveryApp.routes.eager_load!
end

class PoppyTest < Minitest::Test
  POPPY = "/.well-known/poppy.json"
  RESOURCE = "/.well-known/oauth-protected-resource"
  SHOP = { organization: { name: "Café", domain: "shop.example" } }
  ISSUER = "https://id.example/tenant"
  AGENT = { type: "poppy", description: "Help", endpoint: "https://shop.example/chat" }
  PIN = { name: "pin", label: "PIN", secret: true }
  MEDIATED = { version: "1", scopes: ["read"], fields: [PIN] }

  file = ENV.fetch("POPPY_VECTORS", File.expand_path("../../poppy-conformance/vectors/config-vectors.json", __dir__))
  vectors = JSON.parse(File.read(file)).fetch("vectors")
  raise "Expected 50 unique config vectors" unless vectors.map { |v| v.fetch("id") }.uniq.size == 50

  vectors.each do |vector|
    define_method("test_vector_#{vector.fetch("id")}") do
      options = vector.fetch("config")
      if vector.fetch("valid")
        assert DevisePoppy::Configuration.new(options).publications.any?
      else
        assert_raises(ArgumentError) { DevisePoppy::Configuration.new(options) }
      end
    end
  end

  def rack(**options)
    app = ->(_) { [200, { "content-type" => "text/html" }, ["app"]] }
    Rack::MockRequest.new(DevisePoppy::Middleware.new(app, SHOP.merge(options)))
  end

  def get(client, path = POPPY, host = "shop.example")
    client.get(path, "HTTP_HOST" => host)
  end

  def test_railtie_handles_only_the_two_paths_before_host_authorization_and_catch_all
    client = Rack::MockRequest.new(DiscoveryApp)
    assert_equal "SPA", get(client, "/other").body
    assert_equal "SPA", get(client, "#{POPPY}/").body
    assert_equal 403, get(client, "/other", "preview.example").status
    assert_equal "Shop", JSON.parse(get(client, POPPY).body).dig("organization", "name")
    assert_equal({ "app" => true }, JSON.parse(get(client, RESOURCE).body))
    [get(client, RESOURCE, "preview.example"), get(client, POPPY, "preview.example")].each do |response|
      assert_equal 404, response.status
      assert_includes response["cache-control"], "no-store"
      assert_equal "not_found", JSON.parse(response.body)["error"]
    end
  end

  def test_discovery_does_not_touch_a_real_devise_login
    browser = Rack::Test::Session.new(DiscoveryApp)
    browser.post("https://shop.example/login")
    assert browser.last_response["set-cookie"]
    browser.get("https://shop.example#{POPPY}")
    assert_equal 200, browser.last_response.status
    refute browser.last_response["set-cookie"]
    assert_equal [1, nil], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_signed_join_resets_session_and_logs_out_all_loaded_devise_users
    browser = Rack::Test::Session.new(DiscoveryApp)
    browser.post("https://shop.example/login")
    old_id, *rest = JSON.parse(browser.get("https://shop.example/state").body)
    refute_nil old_id
    assert_equal ["old", "private", 3], rest
    url = "https://shop.example/join"
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    logged_out = {}
    assert_equal 303, browser.post(url, { code: }, "test.logged_out" => logged_out).status
    assert_equal({ user: 1, admin: 3 }, logged_out.transform_values(&:id))
    assert logged_out.values.all? { |user| user.remember_created_at.nil? }
    new_id, csrf, key, admin = JSON.parse(browser.get("https://shop.example/state").body)
    refute_equal old_id, new_id
    assert_nil csrf
    assert_nil key
    assert_nil admin
    assert_equal [2, ["read"]], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_join_never_renews_expiring_rails_cookies_before_success
    browser = Rack::Test::Session.new(DiscoveryApp)
    browser.post("https://shop.example/login")
    url = "https://shop.example/join"
    page = browser.get(url)
    refute_includes Array(page["set-cookie"]).join, "_shop="
    assert_equal 400, browser.post(url, code: "invalid").status
    refute browser.last_response["set-cookie"]
    assert_equal 405, browser.put(url).status
    refute browser.last_response["set-cookie"]
    assert_equal [1, nil], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_join_preconditions_do_not_issue_challenges
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    codes = DiscoveryApp::STORE.codes.size
    assert_equal 412, browser.get(url, {}, "HTTP_IF_MATCH" => '"old"').status
    assert_nil browser.last_response["set-cookie"]
    assert_equal 304, browser.get(url, {}, "HTTP_IF_NONE_MATCH" => "*").status
    assert_empty browser.last_response.body
    assert_nil browser.last_response["set-cookie"]
    assert_equal codes, DiscoveryApp::STORE.codes.size
    assert_equal 200, browser.get(url, {}, "HTTP_IF_MATCH" => "*").status
  end

  def test_signed_join_expires_remember_cookie_outside_the_join_path
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    browser.set_cookie("private_admin=old; path=/private", URI(url))
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    refute_includes browser.last_request.cookies, "private_admin"
    DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, browser.post(url, code: code).status
    assert_match(/private_admin=;.*path=\/private;.*max-age=0/i, Array(browser.last_response["set-cookie"]).join("\n"))
  end

  def test_empty_auth_does_not_enable_sign_in
    assert_raises(ArgumentError) { rack(auth: {}, agent: { protocols: [AGENT.merge(access: "signed_in")] }) }
    assert_raises(ArgumentError) { rack(auth: {}, extensions: { "mediated-sign-in" => [MEDIATED] }) }
  end

  def test_registered_endpoints_reject_invalid_or_unknown_scopes
    ["admin", nil, :"bad scope", :missing].each do |scope|
      assert_raises(ArgumentError) { DevisePoppy.browser_session_endpoint("/invalid", store: JoinStore.new, scope:) }
    end
  end

  def test_lazy_admin_store_and_user_sessions_are_isolated
    browser = Rack::Test::Session.new(DiscoveryApp)
    admin = "https://shop.example/admin/join"
    user = "https://shop.example/join"
    admin_code = browser.get(admin).body[/name="code" value="([^"]+)"/, 1]
    user_code = browser.get(user).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::ADMIN_STORE.codes.fetch(admin_code).merge!(authorized: true, user: Admin.new(5))
    assert_equal 303, browser.post(admin, code: admin_code).status
    token = browser.cookie_jar["__Host-poppy_session_admin"]
    assert DiscoveryApp::ADMIN_STORE.lookup(token)
    assert_equal [nil, nil], JSON.parse(browser.get("https://shop.example/account").body)
    assert_equal [5, ["read"], nil], JSON.parse(browser.get("https://shop.example/admin/account").body)
    DiscoveryApp::STORE.codes.fetch(user_code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, browser.post(user, code: user_code).status
    assert_nil DiscoveryApp::ADMIN_STORE.lookup(token)
    assert_equal [nil, nil, 2], JSON.parse(browser.get("https://shop.example/admin/account").body)
  end

  def test_logout_deletes_join_cookie_even_without_rails_cookie_middleware
    store = JoinStore.new
    endpoint = DevisePoppy::BrowserSession::Endpoint.new(:user, -> { store })
    app = Warden::Manager.new(DevisePoppy::BrowserSession.new(->(env) do
      env.fetch("warden").logout(:user)
      [204, {}, []]
    end, { "/join" => endpoint }))
    client = Rack::Test::Session.new(app)
    url = "https://shop.example/join"
    code = client.get(url).body[/name="code" value="([^"]+)"/, 1]
    store.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, client.post(url, code: code).status
    assert_equal 204, client.post("https://shop.example/logout").status
    assert_match(/__Host-poppy_session=;.*max-age=0/i, client.last_response["set-cookie"])
    assert_empty store.sessions
  end

  def test_one_custom_scope_keeps_the_original_policy_key
    store = JoinStore.new
    store.sessions["active"] = JoinStore::Session.new(Admin.new(7), ["orders:read"])
    endpoint = DevisePoppy::BrowserSession::Endpoint.new(:admin, store)
    policy = ->(env) { [200, {}, [JSON.generate(env["devise_poppy.session"]&.scopes)]] }
    app = Warden::Manager.new(DevisePoppy::BrowserSession.new(policy, { "/join" => endpoint }))
    response = Rack::MockRequest.new(app).get("https://shop.example/account", "HTTP_COOKIE" => "__Host-poppy_session_admin=active")
    assert_equal ["orders:read"], JSON.parse(response.body)
  end

  def test_issuer_preserves_trailing_slash_but_browser_base_rejects_it
    issuer = "https://tenant.us.auth0.com/"
    client = rack(oauth: { issuer: })
    assert_equal issuer, JSON.parse(get(client).body).dig("auth", "issuer")
    assert_equal [issuer], JSON.parse(get(client, RESOURCE).body)["authorization_servers"]
    assert_raises(ArgumentError) { rack(web: { browser_session_endpoint: "https://shop.example/join/" }) }
  end

  def test_app_owned_oauth_receives_other_hosts_and_cors_preflight
    client = Rack::MockRequest.new(DiscoveryApp)
    assert_equal({ "app" => true }, JSON.parse(get(client, RESOURCE, "accounts.example").body))
    preflight = client.options(RESOURCE, "HTTP_HOST" => "accounts.example", "HTTP_ORIGIN" => "https://client.example",
                                         "HTTP_ACCESS_CONTROL_REQUEST_METHOD" => "GET")
    assert_equal 204, preflight.status
    assert_equal "GET", preflight["access-control-allow-methods"]
    assert_equal 404, get(client, POPPY, "accounts.example").status
  end

  def test_bound_one_use_join_replaces_login_only_for_a_signed_in_grant
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    browser.post("https://shop.example/login")
    [nil, User.new(2)].each do |user|
      page = browser.get(url)
      assert_equal 200, page.status
      assert_equal "no-store", page["cache-control"]
      assert_includes page["content-security-policy"], "frame-ancestors 'none'"
      assert_equal "same-origin", page["cross-origin-opener-policy"]
      assert_match(/__Host-poppy_join=.*secure; httponly; samesite=strict/i, page["set-cookie"])
      code = page.body[/name="code" value="([^"]+)"/, 1]
      DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: user)
      assert_equal 303, browser.post(url, code: code).status
      assert_equal "/", URI(browser.last_response["location"]).path
      assert_empty browser.cookie_jar[DevisePoppy::BrowserSession::JOIN].to_s
      assert_equal [user&.id || 1, ["read"]], JSON.parse(browser.get("https://shop.example/account").body)
      refute user.tracked if user
      assert_equal 400, browser.post(url, code: code).status
      refute browser.last_response["set-cookie"]
    end
    DiscoveryApp::STORE.sessions.clear
    assert_equal [nil, nil], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_signed_join_clears_a_remember_only_cookie
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    browser.set_cookie("shop_remember=old; path=/", URI(url))
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    assert_equal "old", browser.cookie_jar["shop_remember"]
    DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, browser.post(url, code: code).status
    assert_empty browser.cookie_jar["shop_remember"].to_s
  end

  def test_join_requires_https_and_a_form_body
    browser = Rack::Test::Session.new(DiscoveryApp)
    assert_equal 400, browser.get("http://shop.example/join").status
    url = "https://shop.example/join"
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::STORE.codes.fetch(code)[:authorized] = true
    assert_equal 400, browser.post("#{url}?code=#{code}").status
    assert_equal 400, browser.post(url, { code: }.to_json, "CONTENT_TYPE" => "application/json").status
    assert_equal 303, browser.post(url, code: code).status
  end

  def test_first_submission_consumes_even_with_a_missing_cookie
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::STORE.codes.fetch(code)[:authorized] = true
    assert_equal 400, Rack::Test::Session.new(DiscoveryApp).post(url, code: code).status
    assert_equal 400, browser.post(url, code: code).status
    assert_nil browser.last_response["set-cookie"]
  end

  def test_warden_logout_revokes_the_join
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, browser.post(url, code: code).status
    token = browser.cookie_jar[DevisePoppy::BrowserSession::SESSION]
    assert DiscoveryApp::STORE.lookup(token)
    assert_equal 204, browser.delete("https://shop.example/users/sign_out.json").status
    assert_nil DiscoveryApp::STORE.lookup(token)
    assert_equal [nil, nil], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_devise_account_update_cannot_persist_a_joined_user
    browser = Rack::Test::Session.new(DiscoveryApp)
    url = "https://shop.example/join"
    code = browser.get(url).body[/name="code" value="([^"]+)"/, 1]
    DiscoveryApp::STORE.codes.fetch(code).merge!(authorized: true, user: User.new(2))
    assert_equal 303, browser.post(url, code: code).status
    assert_equal 204, browser.patch("https://shop.example/profile").status
    DiscoveryApp::STORE.revoke(browser.cookie_jar[DevisePoppy::BrowserSession::SESSION])
    assert_equal [nil, nil], JSON.parse(browser.get("https://shop.example/account").body)
  end

  def test_issuer_can_be_implicit_with_app_managed_metadata
    auth = { scopes: { read: "Read orders" } }
    assert_equal auth.deep_stringify_keys, JSON.parse(get(rack(auth: auth)).body)["auth"]
    assert_equal [ISSUER], JSON.parse(get(rack(auth: { issuer: ISSUER }), RESOURCE).body)["authorization_servers"]
    assert_raises(ArgumentError) { rack(auth: { issuer: "https://other.example" }, oauth: { issuer: ISSUER }) }
  end

  def test_unrelated_routes_do_not_claim_the_metadata_path
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      post RESOURCE, to: ->(_) { [200, {}, ["post"]] }
      get RESOURCE, constraints: { host: "other.example" }, to: ->(_) { [200, {}, ["other"]] }
      get "*path", to: ->(_) { [200, {}, ["spa"]] }
    end
    routes.eager_load!
    client = Rack::MockRequest.new(DevisePoppy::Middleware.new(routes, SHOP, routes))
    assert_equal 404, get(client, RESOURCE).status
  end

  def test_conditional_requests_only_for_existing_representations
    client = rack(oauth: { issuer: ISSUER })
    headers = { "HTTP_HOST" => "shop.example", "HTTP_IF_NONE_MATCH" => " * " }
    [POPPY, RESOURCE].each do |path|
      response = client.get(path, headers)
      assert_equal 304, response.status
      assert_equal "Host", response["vary"]
      assert_nil response["content-length"]
      assert_empty response.body
      assert_equal 412, client.head(path, headers.merge("HTTP_IF_MATCH" => '"other"')).status
      assert_equal 200, client.get(path, "HTTP_HOST" => "shop.example", "HTTP_IF_MATCH" => "*").status
      assert_equal 404, client.get(path, headers.merge("HTTP_HOST" => "other.example")).status
    end
    assert_equal 404, rack.get(RESOURCE, headers).status
  end

  def test_caller_cannot_override_serialization_or_change_a_publication
    name = +"Shop"
    def name.to_json(*) = raise("raw object")
    config = DevisePoppy::Configuration.new({ organization: { name:, domain: "shop.example" } })
    name.replace("Changed")
    body = config.publications.fetch("shop.example").discovery
    assert body.frozen?
    assert_equal "Shop", JSON.parse(body).dig("organization", "name")
    assert_raises(ArgumentError) { rack(extensions: { links: [{ version: "1", data: Object.new }] }) }
    assert_raises(ArgumentError) { rack("organization" => nil) }
  end

  def test_app_owned_cookie_is_private
    app = ->(_) { [200, { "Set-Cookie" => "a=b", "Cache-Control" => "public" }, ["app"]] }
    response = get(Rack::MockRequest.new(DevisePoppy::Middleware.new(app, SHOP.merge(enabled: false))), RESOURCE)
    assert_equal "app", response.body
    assert_equal "private, no-store", response["cache-control"]
  end

  def test_nested_ordered_options
    options = ActiveSupport::OrderedOptions.new
    options.organization = ActiveSupport::OrderedOptions.new
    options.organization.name = "Shop"
    options.organization.domain = "shop.example"
    client = Rack::MockRequest.new(DevisePoppy::Middleware.new(nil, options))
    assert_equal "Shop", JSON.parse(get(client).body).dig("organization", "name")
  end

  def test_nosniff_on_every_managed_response
    client = rack
    [get(client), get(client, RESOURCE), client.post(POPPY)].each do |response|
      assert_equal "nosniff", response["x-content-type-options"]
    end
  end

  def test_head_matches_get_even_when_deflater_wraps_rails
    middleware = DevisePoppy::Middleware.new(DiscoveryApp, SHOP.merge(oauth: { issuer: ISSUER }))
    client = Rack::MockRequest.new(Rack::Deflater.new(middleware))
    [POPPY, RESOURCE].each do |path|
      headers = { "HTTP_HOST" => "shop.example", "HTTP_ACCEPT_ENCODING" => "gzip" }
      response = client.get(path, headers)
      head = client.head(path, headers)
      assert_equal response.status, head.status
      assert_equal response.headers, head.headers
      assert_equal response.body.bytesize.to_s, head["content-length"]
      assert_empty head.body
    end
  end

  def test_gemspec_paths_are_relative_even_from_another_directory
    root = File.expand_path("..", __dir__)
    spec = Dir.chdir(__dir__) { Gem::Specification.load(File.join(root, "devise-poppy.gemspec")) }
    assert_equal Dir.glob(["lib/**/*.rb", "LICENSE", "README.md"], base: root).sort, spec.files.sort
    assert_includes spec.files, "lib/devise-poppy.rb"
    assert_includes spec.files, "README.md"
  end

  def test_methods_and_app_owned_route
    [POPPY, RESOURCE].each do |path|
      response = rack.post(path, "HTTP_HOST" => "shop.example")
      assert_equal 405, response.status
      assert_equal "GET, HEAD", response["allow"]
      assert_includes response["cache-control"], "no-store"
    end
    client = rack(manage_oauth_route: false, oauth: { issuer: ISSUER })
    assert_equal "app", client.get(RESOURCE).body
    assert_equal "app", client.post(RESOURCE).body
  end

  def test_raw_host_is_an_exact_authority_not_a_forwarding_hint
    client = rack(hosts: %w[SHOP.example shop.example:8443], oauth: { issuer: ISSUER })
    %w[SHOP.EXAMPLE:443 shop.example:8443].each do |host|
      domain = host.downcase.delete_suffix(":443")
      response = client.get(POPPY, "HTTP_HOST" => host, "HTTP_X_FORWARDED_HOST" => "evil.example")
      assert_equal domain, JSON.parse(response.body).dig("organization", "domain")
      assert_equal "Host", response["vary"]
      resource = get(client, RESOURCE, host)
      assert_equal "https://#{domain}", JSON.parse(resource.body)["resource"]
      assert_equal "Host", resource["vary"]
    end
    [nil, "shop.example:8443:443", "shop.example:0443", "shop.example.", "other.example"].each do |host|
      response = client.get(POPPY, "HTTP_HOST" => host, "HTTP_X_FORWARDED_HOST" => "shop.example")
      assert_equal 404, response.status
    end
  end

  def test_full_document_and_metadata_separate_auth_from_oauth
    options = {
      web: { browser_session_endpoint: "https://shop.example/join", unscoped: true },
      apis: [{ type: "mcp", description: "Search", url: "https://shop.example/mcp" }],
      agent: { protocols: [AGENT.merge(access: "signed_in")] },
      extensions: { "shop.example/orders" => [{ version: "1", endpoint: "https://shop.example/orders" }] },
      supported_versions: { "0.4" => "https://shop.example/old.json" },
      tasks: { endpoint: "https://shop.example/tasks" }
    }
    auth = { issuer: ISSUER, scopes: { read: "Read orders" },
             scope_hints: { read: { changes: "none", personal_data: true } } }
    scopes = %w[read poppy:browser-sign-in]
    client = rack(**options, oauth: auth.merge(scopes_supported: scopes))
    expected = SHOP.merge(options, auth: auth, protocol_version: "1.0")
    assert_equal expected.deep_stringify_keys, JSON.parse(get(client).body)
    metadata = { resource: "https://shop.example", authorization_servers: [ISSUER], scopes_supported: scopes }
    assert_equal metadata.deep_stringify_keys, JSON.parse(get(client, RESOURCE).body)
  end

  def test_disabled_auth_keeps_issuer_and_omits_empty_scope_list
    client = rack(oauth: { issuer: ISSUER, disabled: true, scopes_supported: [] })
    assert_equal({ "issuer" => ISSUER, "disabled" => true }, JSON.parse(get(client).body)["auth"])
    assert_equal({ "resource" => "https://shop.example", "authorization_servers" => [ISSUER] },
                 JSON.parse(get(client, RESOURCE).body))
  end

  def test_agent_can_replace_web
    client = rack(web: { disabled: true }, agent: { protocols: [AGENT] })
    assert_equal true, JSON.parse(get(client).body).dig("web", "disabled")
  end

  def test_invalid_discovery_fails_at_startup
    [
      { hosts: [] }, { hosts: ["999.999.999.999"] }, { hosts: ["0177.0.0.1"] },
      { hosts: ["0.0.0.0"] }, { hosts: ["shop.example:8443:443"] },
      { oauth: { issuer: "https://id.example:443" } }, { oauth: { issuer: "https://id.example?" } },
      { oauth: { issuer: ISSUER, scopes_supported: ["read all"] } },
      { oauth: { issuer: ISSUER, scope_hints: { read: { changes: "none" } } } },
      { web: nil }, { web: { disabled: true } }, { web: { unscoped: true } },
      { apis: [{ type: "mcp", url: "https://shop.example/mcp#x", description: "Search" }] },
      { tasks: { endpoint: "http://shop.example/tasks" } },
      { agent: { protocols: [AGENT.merge(access: "signed_in")] } },
      { extensions: { "mediated-sign-in" => [MEDIATED] }, oauth: { issuer: ISSUER, disabled: true } },
      { extensions: { "custom" => [{ version: "1" }] } },
      { supported_versions: { "0.4" => "https://other.example/poppy.json" } }
    ].each do |options|
      assert_raises(ArgumentError, options.inspect) { rack(**options) }
    end
  end

  def test_mediated_sign_in
    client = rack(oauth: { issuer: ISSUER }, extensions: { "mediated-sign-in" => [MEDIATED] })
    assert_equal [MEDIATED.deep_stringify_keys], JSON.parse(get(client).body).dig("extensions", "mediated-sign-in")
    [
      { scopes: [] }, { scopes: ["read all"] }, { fields: [] },
      { fields: [PIN, PIN] }, { fields: [PIN.merge(name: "client_secret")] },
      { fields: [PIN.merge(name: "\u00a0client_secret ")] }, { fields: [PIN.merge(name: "")] },
      { fields: [PIN.merge(label: "\ufeff")] }, { fields: [PIN.merge(secret: 1)] },
      { fields: [PIN.merge(unexpected: true)] }
    ].each do |changes|
      error = assert_raises(ArgumentError, changes.inspect) do
        rack(oauth: { issuer: ISSUER }, extensions: { "mediated-sign-in" => [MEDIATED.merge(changes)] })
      end
      assert_includes error.message, "extensions.mediated-sign-in"
    end
  end

  def test_browser_extensions_require_join_only_for_browser_access
    operations = { version: "1", endpoint: "https://shop.example/operations" }
    [{ operations: [operations] }, { "browser-control" => [{ version: "1" }] }].each do |extensions|
      error = assert_raises(ArgumentError) { rack(extensions: extensions) }
      assert_includes error.message, "web.browser_session_endpoint"
      client = rack(extensions: extensions, web: { browser_session_endpoint: "https://shop.example/join" })
      assert_equal 200, get(client).status
    end
    assert_equal 200, get(rack(extensions: { operations: [{ version: "1" }] })).status
  end

  def test_boot_errors_identify_fields_without_printing_values
    api = { type: "mcp", url: "https://shop.example/api" }
    cases = [
      ["config", { sensitive: true }],
      ["organization", { organization: nil }],
      ["organization.domain", { organization: { name: "Shop" } }],
      ["organization.name", { organization: { name: "\ufeff", domain: "shop.example" } }],
      ["web", { web: { sensitive: true } }],
      ["apis[0].description", { apis: [api] }],
      ["oauth.issuer", { oauth: {} }],
      ["oauth.scopes", { oauth: { issuer: ISSUER, scopes: { "read all" => "Text" } } }],
      ["oauth.scopes", { oauth: { issuer: ISSUER, scopes: { read: " " } } }],
      ["oauth.scope_hints", { oauth: { issuer: ISSUER, scope_hints: { "read all" => { changes: "none", personal_data: true } } } }],
      ["oauth.scope_hints.changes", { oauth: { issuer: ISSUER, scope_hints: { read: { changes: "sensitive", personal_data: false } } } }],
      ["agent.protocols[0].access", { agent: { protocols: [AGENT.merge(access: "sensitive")] } }],
      ["agent.protocols[0].endpoint", { agent: { protocols: [AGENT.merge(endpoint: "http://sensitive.example")] } }],
      ["extensions", { extensions: { "shop.example/a\u00a0b" => [{ version: "1" }] } }],
      ["extensions[0].version", { extensions: { links: [{ version: "" }] } }],
      ["extensions[0].endpoint", { extensions: { links: [{ version: "1", endpoint: "http://sensitive.example" }] } }],
      ["supported_versions", { supported_versions: { "1" => "https://shop.example/other" } }],
      ["supported_versions", { supported_versions: { "1.0" => "https://shop.example/other" } }]
    ]
    cases.each do |path, options|
      error = assert_raises(ArgumentError, path) { rack(**options) }
      assert_includes error.message, "#{path}:"
      refute_includes error.message, "sensitive"
    end
    ["http://sensitive.example", "HTTPS://sensitive.example", "https://shop.example/%xx",
     "https://shop.example/?q=bad\\query", "https://shop.example/?q=\t"].each do |url|
      error = assert_raises(ArgumentError) { rack(tasks: { endpoint: url }) }
      assert_equal "tasks.endpoint: Expected an HTTPS URL", error.message
    end
  end
end
