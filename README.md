# Chirpy Starter

[![Gem Version](https://img.shields.io/gem/v/jekyll-theme-chirpy)][gem]&nbsp;
[![GitHub license](https://img.shields.io/github/license/cotes2020/chirpy-starter.svg?color=blue)][mit]

When installing the [**Chirpy**][chirpy] theme through [RubyGems.org][gem], Jekyll can only read files in the folders
`_data`, `_layouts`, `_includes`, `_sass` and `assets`, as well as a small part of options of the `_config.yml` file
from the theme's gem. If you have ever installed this theme gem, you can use the command
`bundle info --path jekyll-theme-chirpy` to locate these files.

The Jekyll team claims that this is to leave the ball in the user’s court, but this also results in users not being
able to enjoy the out-of-the-box experience when using feature-rich themes.

To fully use all the features of **Chirpy**, you need to copy the other critical files from the theme's gem to your
Jekyll site. The following is a list of targets:

```shell
.
├── _config.yml
├── _plugins
├── _tabs
└── index.html
```

To save you time, and also in case you lose some files while copying, we extract those files/configurations of the
latest version of the **Chirpy** theme and the [CD][CD] workflow to here, so that you can start writing in minutes.

## Usage

Check out the [theme's docs](https://github.com/cotes2020/jekyll-theme-chirpy/wiki).

## Local development with Docker

A Docker setup is included so you can run the Jekyll development server without
installing Ruby locally. It uses Ruby 3.3 (the same version as the deploy
workflow) and enables LiveReload plus file polling for reliable rebuilds.

Requirements: Docker with the Compose plugin (`docker compose`, bundled with
modern Docker Desktop and Docker Engine).

Start the server:

```shell
docker compose up --build
```

Then open <http://localhost:4000>. Edits to posts, layouts, and config are
rebuilt automatically and the browser reloads via LiveReload.

Useful commands:

```shell
docker compose up --build -d   # run in the background
docker compose logs -f         # follow the Jekyll logs
docker compose down            # stop the container
docker compose down -v         # stop and remove the cached gem volume
```

Run a one-off command (for example the link checker) inside the same image:

```shell
docker compose run --rm jekyll bundle exec htmlproofer _site --disable-external
```

Notes:

- Files generated inside the container (`_site`, `.jekyll-cache`, `Gemfile.lock`)
  may be owned by `root` on Linux. If that is a problem, set `user: "${UID}:${GID}"`
  in `docker-compose.yml` (and run `bundle install` once) or remove them with
  `sudo rm -rf _site .jekyll-cache`.
- On SELinux hosts (e.g. Fedora) you may need to append `:Z` to the bind mount:
  `- .:/srv/jekyll:Z`.
- Gem versions are cached in a Docker volume; after changing the `Gemfile`,
  run `docker compose up --build` (or the entrypoint will install the missing
  gems automatically on startup).

## Contributing

This repository is automatically updated with new releases from the theme repository. If you encounter any issues or want to contribute to its improvement, please visit the [theme repository][chirpy] to provide feedback.

## License

This work is published under [MIT][mit] License.

[gem]: https://rubygems.org/gems/jekyll-theme-chirpy
[chirpy]: https://github.com/cotes2020/jekyll-theme-chirpy/
[CD]: https://en.wikipedia.org/wiki/Continuous_deployment
[mit]: https://github.com/cotes2020/chirpy-starter/blob/master/LICENSE
