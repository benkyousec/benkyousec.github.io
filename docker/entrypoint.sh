#!/usr/bin/env bash
#
# Keep the installed gems in sync with the mounted Gemfile/Gemfile.lock before
# handing control to the Jekyll command. The first run (or any Gemfile change)
# installs the missing gems; later runs are effectively a no-op.

set -euo pipefail

if ! bundle check >/dev/null 2>&1; then
  echo "==> Bundle out of date, installing gems..."
  bundle install --jobs 4 --retry 3
fi

exec "$@"
