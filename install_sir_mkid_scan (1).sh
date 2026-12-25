#!/data/data/com.termux/files/usr/bin/bash
set -e
APP_DIR="$HOME/.sirmkid_scan"
BIN_DIR="$PREFIX/bin"
mkdir -p "$APP_DIR" "$BIN_DIR" "$APP_DIR/reports"
cp "$(dirname "$0")/sir_mkid_scan_v1.py" "$APP_DIR/sir_mkid_scan_v1.py"
chmod +x "$APP_DIR/sir_mkid_scan_v1.py"
cat > "$BIN_DIR/sir_scan" <<'LAUNCHER'
#!/data/data/com.termux/files/usr/bin/bash
exec python "$HOME/.sirmkid_scan/sir_mkid_scan_v1.py" "$@"
LAUNCHER
chmod +x "$BIN_DIR/sir_scan"
if [ ! -f "$APP_DIR/sni_hosts.txt" ]; then
  cat > "$APP_DIR/sni_hosts.txt" <<'HOSTS'
# One hostname per line; only hosts you own or are authorized to test.
example.com
HOSTS
fi
echo
echo "SIR_MKID SCAN V1 installed."
echo "Start it with: sir_scan"
echo "SNI list: $APP_DIR/sni_hosts.txt"
echo "Reports:   $APP_DIR/reports/"
