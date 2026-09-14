#!/usr/bin/env bash
#
# Bootstrap a new blog post
#
# Creates:
#   _posts/<date>-<slug>.md
#   assets/img/<date>-<slug>/
#
# Usage: bash tools/new-post.sh [options]

set -eu

POSTS_DIR="_posts"
IMG_DIR="assets/img"

help() {
  echo "Bootstrap a new blog post"
  echo
  echo "Usage:"
  echo "   bash tools/new-post.sh [options]"
  echo
  echo "Options:"
  echo "     -t, --title <TITLE>          Post title (prompted if omitted)."
  echo "     -d, --description <TEXT>     Post description."
  echo "     -g, --tags <TAG TAG ...>     Space separated tags."
  echo "     -c, --categories <A, B>      Comma separated categories."
  echo "     -i, --image <FILE>           Thumbnail filename inside the asset dir."
  echo "     -e, --edit                   Open the new post in \$EDITOR."
  echo "     -h, --help                   Print this information."
  echo
  echo "Any value left out is prompted for interactively (except when passed as a flag)."
}

title=""
description=""
tags=""
categories=""
image=""
edit=false

# Allow non-interactive values via flags; everything else is prompted.
while (($#)); do
  opt="$1"
  case $opt in
  -t | --title)
    title="$2"
    shift 2
    ;;
  -d | --description)
    description="$2"
    shift 2
    ;;
  -g | --tags)
    tags="$2"
    shift 2
    ;;
  -c | --categories)
    categories="$2"
    shift 2
    ;;
  -i | --image)
    image="$2"
    shift 2
    ;;
  -e | --edit)
    edit=true
    shift
    ;;
  -h | --help)
    help
    exit 0
    ;;
  *)
    echo -e "> Unknown option: '$opt'\n"
    help
    exit 1
    ;;
  esac
done

slugify() {
  echo "$1" |
    tr '[:upper:]' '[:lower:]' |
    sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//'
}

# Prompt for the title if it was not supplied.
if [[ -z $title ]]; then
  read -r -p "Post title: " title
fi

title="$(echo "$title" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
if [[ -z $title ]]; then
  echo "> A title is required." >&2
  exit 1
fi

slug="$(slugify "$title")"
date="$(date +%Y-%m-%d)"
base="${date}-${slug}"
post_file="${POSTS_DIR}/${base}.md"
post_img_dir="${IMG_DIR}/${base}"

if [[ -e $post_file ]]; then
  echo "> Post already exists: $post_file" >&2
  exit 1
fi

# Prompt for optional metadata when not supplied via flags.
if [[ -z $description ]]; then
  read -r -p "Description (optional): " description
fi
if [[ -z $tags ]]; then
  read -r -p "Tags (space separated, optional): " tags
fi
if [[ -z $categories ]]; then
  read -r -p "Categories (comma separated, optional): " categories
fi
if [[ -z $image ]]; then
  read -r -p "Thumbnail filename (optional): " image
fi

# Escape double quotes for YAML front matter.
yaml_escape() { echo "$1" | sed 's/"/\\"/g'; }

mkdir -p "$post_img_dir"

{
  echo "---"
  echo "layout: post"
  echo "title: \"$(yaml_escape "$title")\""
  echo "date: ${date}"
  [[ -n $tags ]] && echo "tags: ${tags}"
  echo "description: $(yaml_escape "$description")"
  if [[ -n $image ]]; then
    echo "image: \"/${post_img_dir}/${image}\""
  else
    echo "image: \"/${post_img_dir}/\""
  fi
  if [[ -n $categories ]]; then
    # Normalise "a, b" and "a,b" into "a, b".
    normalised="$(echo "$categories" | sed -E 's/[[:space:]]*,[[:space:]]*/, /g; s/^[[:space:]]+//; s/[[:space:]]+$//')"
    echo "categories: [${normalised}]"
  else
    echo "categories: []"
  fi
  echo "---"
  echo
} >"$post_file"

# Keep the empty asset directory tracked by git until images are added.
if ! find "$post_img_dir" -mindepth 1 -maxdepth 1 | read -r _; then
  touch "${post_img_dir}/.gitkeep"
fi

echo
echo "> Created post:      $post_file"
echo "> Created asset dir: $post_img_dir/"
if [[ -n $image ]]; then
  echo "> Add your thumbnail to: ${post_img_dir}/${image}"
fi

if $edit; then
  "${EDITOR:-vi}" "$post_file"
fi
