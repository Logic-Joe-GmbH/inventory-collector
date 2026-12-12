#!/bin/sh
# Example for the administrator: writes the list of running containers the
# collector reads. Runs as root (or as a member of the docker group) from its
# own timer; the collector itself never talks to Docker.
#
# The list has one line per container: name, image, digest, separated by tabs.
# Nothing else belongs in it: no environment variables, no command lines, no
# labels. The collector drops every line of another shape and then reports the
# list as incomplete. A list older than a day and a half (configurable) counts
# as stale: the platform then keeps what it knows and shows a deviation.
set -eu
umask 022

out=/var/lib/inventory-collector-admin/containers.tsv

{
  printf '# name\timage\tdigest\n'
  docker ps --no-trunc --format '{{.ID}}' | while read -r id; do
    # A container that stops between the listing and the inspection is left out;
    # it must not end the run and leave the old list in place.
    name="$(docker inspect --format '{{.Name}}' "${id}" 2>/dev/null | sed 's|^/||')" || continue
    image="$(docker inspect --format '{{.Config.Image}}' "${id}" 2>/dev/null)" || continue
    image_id="$(docker inspect --format '{{.Image}}' "${id}" 2>/dev/null)" || continue
    [ -n "${name}" ] && [ -n "${image}" ] && [ -n "${image_id}" ] || continue
    # The digest under which the image was pulled; "-" for an image built on this host.
    digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${image_id}" 2>/dev/null \
      | sed -n '1s|^.*@||p')" || digest=""
    printf '%s\t%s\t%s\n' "${name}" "${image}" "${digest:--}"
  done
} > "${out}.new"

chmod 0644 "${out}.new"
mv "${out}.new" "${out}"
