# syntax=docker/dockerfile:1

# Ruby 3.3 matches the version used by the GitHub Pages deploy workflow.
FROM ruby:3.3-slim-bookworm

# Packages required to compile native gems (eventmachine, nokogiri, ...) and
# for Jekyll's timezone support.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        git \
        libffi-dev \
        libssl-dev \
        libyaml-dev \
        pkg-config \
        tzdata \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    JEKYLL_ENV=development \
    BUNDLE_PATH=/usr/local/bundle \
    BUNDLE_APP_CONFIG=/usr/local/bundle

WORKDIR /srv/jekyll

# Install gems at build time so this layer is cached until the Gemfile changes.
# The runtime entrypoint re-checks the mounted Gemfile and installs anything missing.
COPY Gemfile ./
RUN gem install bundler --no-document \
    && bundle install --jobs 4 --retry 3

COPY docker/entrypoint.sh /usr/local/bin/jekyll-entrypoint
RUN chmod +x /usr/local/bin/jekyll-entrypoint

# 4000 = Jekyll site, 35729 = LiveReload websocket
EXPOSE 4000 35729

ENTRYPOINT ["jekyll-entrypoint"]
CMD ["bundle", "exec", "jekyll", "serve", "--host", "0.0.0.0", "--port", "4000", "--livereload", "--force_polling"]
