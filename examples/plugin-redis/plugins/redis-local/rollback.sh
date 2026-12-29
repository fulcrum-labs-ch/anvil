# Remove the anvil include from Ubuntu's stock redis.conf (atomic rewrite
# preserving mode and ownership) and stop redis-server before [reload]
# restarts it with the restored config. Package removal stays manual.
conf=/etc/redis/redis.conf
inc='include /etc/redis/anvil.conf'
if [ -f "$conf" ] && [ ! -L "$conf" ] && grep -qxF "$inc" "$conf"; then
  tmp=$(mktemp /etc/redis/.redis.conf.anvil.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  rc=0
  grep -vxF "$inc" "$conf" > "$tmp" || rc=$?
  [ "$rc" -le 1 ]
  chown --reference="$conf" "$tmp"
  chmod --reference="$conf" "$tmp"
  mv -f -T "$tmp" "$conf"
fi
systemctl stop redis-server 2>/dev/null || true
