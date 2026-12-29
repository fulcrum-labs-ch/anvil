# Stop redis-server if installed; package removal stays manual.
systemctl stop redis-server 2>/dev/null || true
