# frozen_string_literal: true

module DevisePoppy
  class Railtie < Rails::Railtie
    config.devise_poppy = nil
    config.devise_poppy_joins = {}

    initializer "devise_poppy.middleware", after: :load_config_initializers, before: :build_middleware_stack do |app|
      if app.config.devise_poppy
        app.middleware.insert_before 0, Middleware, app.config.devise_poppy, app.routes
      end

      joins = app.config.devise_poppy_joins
      next if joins.empty?

      app.middleware.use BrowserSession, joins.freeze
      # Rails applies moves after inserts, including the app's own moves of Warden.
      app.middleware.move_after Warden::Manager, BrowserSession
    end
  end
end
