# frozen_string_literal: true

require_relative "configuration"

module DevisePoppy
  def self.precondition_status(env)
    return 412 if env.key?("HTTP_IF_MATCH") && env["HTTP_IF_MATCH"].strip != "*"
    304 if env["HTTP_IF_NONE_MATCH"]&.strip == "*"
  end

  class Middleware
    DISCOVERY = "/.well-known/poppy.json"
    RESOURCE = "/.well-known/oauth-protected-resource"
    NOT_FOUND = '{"error":"not_found"}'

    def initialize(app, options, routes = nil)
      @app = app
      @config = Configuration.new(options)
      @routes = routes
    end

    def call(env)
      path = env["PATH_INFO"]
      resource = path == RESOURCE
      return @app.call(env) unless path == DISCOVERY || (resource && @config.manage_oauth_route != false)

      method = env["REQUEST_METHOD"]
      head = method == "HEAD"
      if resource && @config.manage_oauth_route.nil? && (head || method == "GET" || method == "OPTIONS") &&
         application_route?(env)
        existing = existing_resource(env)
        return existing if existing
      end
      return response(405, '{"error":"method_not_allowed"}', head) unless head || method == "GET"

      # Rack::Request#host strips ports and can prefer forwarding headers.
      host = env["HTTP_HOST"]
      publication = @config.publications[host.downcase(:ascii)] if host&.ascii_only?
      return response(404, NOT_FOUND, head) unless publication
      body = resource ? publication.resource : publication.discovery
      return response(404, NOT_FOUND, head) unless body
      case DevisePoppy.precondition_status(env)
      when 412 then return response(412, '{"error":"precondition_failed"}', head)
      when 304 then return [304, cache_headers, []]
      end

      response(200, body, head)
    end

    private

    def application_route?(env)
      return true unless @routes

      request = ActionDispatch::Request.new(env.merge("REQUEST_METHOD" => "GET"))
      # Rails discards the AST behind Route#glob? when eager loading.
      @routes.routes.any? do |route|
        route.path.match(RESOURCE) && !route.path.spec.to_s.include?("*") && route.matches?(request)
      end
    end

    def existing_resource(env)
      status, headers, body = @app.call(env)
      headers = headers.transform_keys(&:downcase)
      # A SPA fallback isn't protected resource metadata, even with a 200.
      media_type = headers["content-type"].to_s.partition(";").first.strip
      if status == 404 || (status == 200 && media_type.casecmp?("text/html"))
        body.close if body.respond_to?(:close)
        return
      end
      headers["cache-control"] = "private, no-store" if headers["set-cookie"]
      [status, headers, body]
    end

    def cache_headers
      { "vary" => "Host", "cache-control" => "private, max-age=300, no-transform" }
    end

    def response(status, body, head)
      headers = status == 200 ? cache_headers : { "cache-control" => "no-store, no-transform" }
      headers["content-type"] = "application/json; charset=utf-8"
      headers["x-content-type-options"] = "nosniff"
      headers["content-length"] = body.bytesize.to_s
      headers["allow"] = "GET, HEAD" if status == 405
      [status, headers, head ? [] : [body]]
    end
  end
end
