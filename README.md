# devise-poppy

Railtie and Rack middleware for [Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/docs/1.0/spec.md) AI agent discovery and browser sign-in in Ruby on Rails apps using Devise. Serves `/.well-known/poppy.json` and optional [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) OAuth protected resource metadata at `/.well-known/oauth-protected-resource` without starting a Rails session, and joins approved agent browser sessions through Devise and Warden.

Requires Ruby 3.2+, Rails 7.2–8.1, and Devise 4.9.3–5.x. For plain Rails or Rack apps without Devise, [`rails-poppy`](https://github.com/switchfrog/rails-poppy) serves the same `/.well-known/poppy.json` and OAuth discovery endpoints without a Devise dependency.

## Install

```sh
bundle add devise-poppy
```

Configure `Rails.application.config.devise_poppy` in an initializer and restart Rails (no routes to draw):

```ruby
# config/initializers/poppy.rb
Rails.application.config.devise_poppy = {
  organization: { name: "Shop", domain: "shop.example" }
}
```

Query `bin/rails server` with your configured `Host` header:

```sh
curl -H 'Host: shop.example' http://localhost:3000/.well-known/poppy.json
```

```json
{
  "protocol_version": "1.0",
  "organization": { "name": "Shop", "domain": "shop.example" },
  "web": {}
}
```

`"web": {}` means ordinary signed-out browsing. An agent fetching this URL gets the same static document whether a visitor is signed in or not. The gem doesn't add a login button, run an OAuth server, verify JWTs, or collect analytics.

## Why not put the file in `public/`?

A static file in `public/.well-known/` will happily advertise your production domain from a staging or review app, and a Rails SPA catch-all can turn a missing OAuth metadata path into `200 OK` and the entire front page.

The Railtie inserts `DevisePoppy::Middleware` ahead of `ActionDispatch::HostAuthorization`, SSL redirects, and `Warden::Manager`. On managed paths it checks the raw `Host` header (`X-Forwarded-Host` doesn't count) and returns a JSON `404` with `Cache-Control: no-store, no-transform` for unlisted hosts. Enforce HTTPS at the edge and preserve `Host`. Leave `config.devise_poppy` unset to skip discovery.

If you use `Rack::Attack`, move it **before** `DevisePoppy::Middleware` so discovery and join requests are throttled too:

```ruby
# config/application.rb
module ShopApp
  class Application < Rails::Application
    # ...
    config.middleware.move_before DevisePoppy::Middleware, Rack::Attack
  end
end
```

Check `bin/rails middleware` after reordering; a limiter placed below `DevisePoppy::BrowserSession` won't see the join form either.

`localhost` isn't a dotted host, so `Host: localhost:3000` returns `404`. For local browser testing, set `hosts` in development—that list replaces `[organization[:domain]]`, and each host gets its own `organization.domain` and OAuth `resource` (include non-default ports, omit `:443`):

```ruby
# config/initializers/poppy.rb
Rails.application.config.devise_poppy = {
  organization: { name: "Shop", domain: "shop.example" },
  hosts: Rails.env.local? ? ["shop.example", "127.0.0.1:3000"] : ["shop.example"]
}
```

## Advertising APIs and OAuth metadata

Without `oauth`, an existing non-wildcard Rails route for `/.well-known/oauth-protected-resource` keeps its own hosts and CORS preflight, while a missing route or HTML fallback gets a JSON `404`. If an engine or upstream middleware owns the path, set `manage_oauth_route: false` to bypass it completely, or `manage_oauth_route: true` to take over the path even without an issuer.

To have the gem serve [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata alongside APIs and scope hints, add `oauth`:

```ruby
# config/initializers/poppy.rb
Rails.application.config.devise_poppy = {
  organization: { name: "Shop", domain: "shop.example" },
  apis: [
    { type: "openapi", url: "https://shop.example/openapi.json", description: "Orders" },
    { type: "mcp", url: "https://shop.example/mcp", description: "Catalog search" }
  ],
  oauth: {
    issuer: "https://id.shop.example",
    scopes_supported: ["orders:read"]
  },
  auth: {
    scopes: { "orders:read" => "Read order history" },
    scope_hints: { "orders:read" => { changes: "none", personal_data: true } }
  }
}
```

`GET /.well-known/oauth-protected-resource` with `Host: shop.example` now returns:

```json
{
  "resource": "https://shop.example",
  "authorization_servers": ["https://id.shop.example"],
  "scopes_supported": ["orders:read"]
}
```

Copy your issuer string verbatim, including a trailing slash if it uses one. The authorization server must list `https://shop.example` in its `protected_resources`. If you omit `scopes_supported` (or leave it empty), agents look to the issuer's metadata for supported scopes.

Set `oauth: { issuer: "https://id.shop.example", disabled: true }` to stop offering new agent sign-ins without changing the company's canonical identifier. That flag does not revoke existing refresh tokens—revoke them at the issuer when ending access.

`poppy.json` publishes `issuer`, `scopes`, and `scope_hints` under `auth`. You can keep `scopes` and `scope_hints` inside `oauth` instead; if supplied in both places, they must match. When your app serves its own RFC 9728 metadata, you can pass `auth` alone—include `auth.issuer` to select among multiple authorization servers (it also backs the fallback resource document if the app doesn't answer).

## Joining a browser session

Skip this section if you're only publishing discovery. Direct Sign-In runs on your OAuth server; [Poppy 1.0 §6 browser join](https://personalagentprotocol.org/docs/1.0/spec.md#web-browsing) is how an agent brings an approved Session into **its own browser** without handing that browser an access token.

Advertise `web.browser_session_endpoint` (HTTPS, no trailing slash, query, or fragment) alongside `poppy:browser-sign-in`, and register the join endpoint with `DevisePoppy.browser_session_endpoint`:

```ruby
# config/initializers/poppy.rb
Rails.application.config.devise_poppy = {
  organization: { name: "Shop", domain: "shop.example" },
  web: { browser_session_endpoint: "https://shop.example/poppy/session" },
  oauth: {
    issuer: "https://id.shop.example",
    scopes_supported: ["orders:read", "poppy:browser-sign-in"],
    scopes: {
      "orders:read" => "Read order history",
      "poppy:browser-sign-in" => "Browse signed in with the permissions you approve"
    }
  }
}

DevisePoppy.browser_session_endpoint("/poppy/session", store: -> { ShopJoinStore })
```

`ShopJoinStore` is yours to implement, backed by storage every web worker shares. Passing `-> { ShopJoinStore }` defers constant resolution so Rails can autoload from `app/`; you can also pass a store object directly. `DevisePoppy::BrowserSession` runs after `Warden::Manager`, needs no Rails route for the form, and requires `request.ssl?` to be true behind your TLS proxy.

1. `GET /poppy/session` calls `store.issue(code:, binding:, expires_at:)` with a 60-second expiry, sends `code` in an HTML `POST` form, and stores `binding` in a `__Host-poppy_join` cookie.
2. Implement `POST /poppy/session/authorize` in your Rails app. Check `Poppy-Version: 1.0`, verify the agent's `Poppy-Session` header, and validate any access token (including `poppy:browser-sign-in`). Authorize a fresh `code` once—recording the Session, account (if any), and scopes—and return `204`.
3. When the browser submits the form, `store.consume(code:, binding:)` must **atomically consume `code` on the first attempt**, even when `binding` is `nil` or wrong. Return `nil` unless `binding` matches and `code` is authorized and unexpired; otherwise return `DevisePoppy::BrowserSession::Grant.new(token, expires_at, signed_in)` with a fresh opaque token, a `Time` no later than the Session expiry, and a boolean.
4. The middleware clears `__Host-poppy_join`, sets a `Secure`, `HttpOnly`, `SameSite=Strict` `__Host-poppy_session` cookie, and redirects (`303`) to `/`. On later HTTPS requests, `store.lookup(token)` returns a live Session responding to `#user` (`nil` for guests), or `nil` when expired, revoked, or unknown. Warden receives the user for that request only (`store: false, event: :fetch`), without writing to the Rails session or counting each page view as a new sign-in.

A signed-in join signs out all currently loaded Devise scopes via `warden.logout` (triggering Devise's `:rememberable` logout hook for loaded users), resets the Rails session and CSRF token, and revokes plus expires any other registered `devise-poppy` join cookies. Because a browser can hold a remember cookie without a user loaded in Warden—or under a narrower cookie `:path` than the join endpoint—the gem also inspects every `:rememberable` Devise mapping and explicitly expires its configured cookie (`remember_user_token` / `remember_<scope>_token`, or the custom `:key` and cookie options in `rememberable_options`). Arbitrary non-Devise cookies are not scrubbed.

Guest joins (`signed_in = false`) leave existing Devise logins untouched. The middleware calls `store.revoke(token)` when replacing a joined session or when the joined user signs out; also invalidate tokens in your store when the user disconnects the agent.

The default Devise scope is `:user`. For additional mappings, pass `scope:` with a separate path and store (for example `DevisePoppy.browser_session_endpoint("/admin/poppy/session", store: -> { AdminJoinStore }, scope: :admin)`). Each scope gets its own cookies and entry in `request.env["devise_poppy.sessions"]`; `request.env["devise_poppy.session"]` points to your sole scope, or to `:user` when several are registered.

**Check granted scopes in your controllers or authorization policy.** `current_user` tells you who signed in, not which scopes they approved for the joined browser:

```ruby
# app/controllers/orders_controller.rb
class OrdersController < ApplicationController
  before_action :authenticate_user!
  before_action :require_orders_read_scope!

  private

  def require_orders_read_scope!
    join = request.env["devise_poppy.session"]
    return unless join

    head :forbidden if !join.user || !join.scopes.include?("orders:read")
  end
end
```

If your website intentionally grants full account access to a joined browser instead, set `web: { browser_session_endpoint: "https://shop.example/poppy/session", unscoped: true }`, describe that access clearly, and require consent for it. Don't advertise a join URL until your store, `/authorize` endpoint, and scope policy are deployed, and filter join `code` values and tokens from logs.

## Other discovery fields

Configuration accepts string or symbol keys, and invalid options raise `ArgumentError` at boot. Use HTTPS URLs and keep secrets out of discovery documents.

| Option | Example or constraint |
| --- | --- |
| `organization.logo_uri` | `"https://shop.example/logo.png"` |
| `web.disabled` | `true` directs agents to `apis` or `agent` instead of web browsing (requires `apis` or `agent`; don't combine with `browser_session_endpoint`). |
| `agent` | `{ protocols: [{ type: "poppy", description: "Support", endpoint: "https://shop.example/chat", access: "session" }] }`. `"signed_in"` requires an enabled issuer. |
| `tasks` | `{ endpoint: "https://shop.example/tasks" }` |
| `extensions` | `{ "shop.example/orders" => [{ version: "1", endpoint: "https://shop.example/orders" }] }`. Standard Poppy extension names omit the domain prefix. |
| `supported_versions` | `{ "0.4" => "https://shop.example/poppy-0.4.json" }` on a single host matching the serving host. |
| `enabled` | `false` returns a non-cacheable JSON `404` on managed paths. |

Managed paths accept `GET` and `HEAD`. Successful discovery responses carry `Vary: Host` and `Cache-Control: private, max-age=300, no-transform`; the join form and error responses are not cacheable.

## Development

Tests run against the 50 shared [Poppy configuration vectors](https://github.com/switchfrog/poppy-conformance/blob/main/vectors/config-vectors.json). Check out `poppy-conformance` alongside this repository or point `POPPY_VECTORS` at `config-vectors.json`:

```sh
bundle install
bundle exec ruby -Ilib test/poppy_test.rb
gem build --strict devise-poppy.gemspec
```

Export `RAILS_VERSION=7.2` and `DEVISE_VERSION=4.9` before `bundle install` to test a different matrix pairing.

## License

[MIT](https://github.com/switchfrog/devise-poppy/blob/main/LICENSE)
