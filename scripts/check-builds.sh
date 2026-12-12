#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

module_path="github.com/gsmlg-dev/caddy-plugins"
caddy_version="$(go list -m -f '{{.Version}}' github.com/caddyserver/caddy/v2)"
xcaddy_bin="${XCADDY_BIN:-xcaddy}"
mkdir -p "$repo_root/bin"

plugin_paths=(adminui storage/s3 oauth2 handlerplugin proxydump dns/route53 ip-location proxy-server forwardproxy vpn)
module_ids=(
  http.handlers.caddy_admin_ui
  caddy.storage.s3
  http.handlers.caddy_oauth2
  http.handlers.handler_plugin
  http.handlers.reverse_proxy_dump
  dns.providers.route53
  "http.handlers.ip_location ip_location"
  "http.handlers.proxy_client http.handlers.proxy_pac http.handlers.proxy_server"
  http.handlers.forward_proxy
  "vpn http.handlers.vpn caddy.packetconns.vpn"
)

for plugin_index in "${!plugin_paths[@]}" all; do
  if [[ "$plugin_index" == all ]]; then
    plugin_path=all
  else
    plugin_path="${plugin_paths[$plugin_index]}"
  fi
  output="$repo_root/bin/caddy-${plugin_path//\//-}"
  "$xcaddy_bin" build "$caddy_version" \
    --output "$output" \
    --with "$module_path/$plugin_path" \
    --replace "$module_path=$repo_root"

  module_list="$output.modules"
  "$output" list-modules > "$module_list"
  for check_index in "${!module_ids[@]}"; do
    read -r -a ids <<< "${module_ids[$check_index]}"
    for id in "${ids[@]}"; do
      if [[ "$plugin_index" == all || "$plugin_index" == "$check_index" ]]; then
        grep -Fxq "$id" "$module_list"
      elif grep -Fxq "$id" "$module_list"; then
        printf 'Unexpected module %s in %s\n' "$id" "$plugin_path" >&2
        exit 1
      fi
    done
  done
  printf 'Verified %s with Caddy %s\n' "$plugin_path" "$caddy_version"
done
