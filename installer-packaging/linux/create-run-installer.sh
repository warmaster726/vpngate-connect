#!/bin/sh
# Build a single-file self-extracting Linux installer from a Rust installer AppDir.
set -eu

usage() {
  cat <<'EOF'
Usage: create-run-installer.sh <AppDir> <output.run>

The generated .run file contains the Rust installer application and its runtime
libraries, but no client binaries. The helper downloads the version-matched prebuilt
client archive during installation; it does not compile the client locally. Launching
without arguments opens the installer GUI. CLI actions can be passed directly, for example:

  ./vpngate-installer-linux-x64.run install --yes
  ./vpngate-installer-linux-x64.run uninstall --yes
EOF
}

if [ "$#" -ne 2 ]; then
  usage >&2
  exit 2
fi

appdir=$1
output=$2
if [ ! -d "$appdir" ] || [ ! -x "$appdir/AppRun" ]; then
  echo "[error] AppDir must contain an executable AppRun: $appdir" >&2
  exit 1
fi

output_dir=$(dirname -- "$output")
mkdir -p "$output_dir"
output_dir=$(CDPATH= cd -- "$output_dir" && pwd -P)
output="$output_dir/$(basename -- "$output")"
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpngate-run-build.XXXXXX")
cleanup() {
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

payload="$temp_dir/payload.tar.gz"
tar -czf "$payload" -C "$appdir" .

cat > "$temp_dir/stub" <<'STUB'
#!/bin/sh
# Self-extracting VPN Gate Connect installer. The compressed AppDir follows the marker.
set -u

case "$0" in
  /*) script_path=$0 ;;
  */*) script_path=$(pwd -P)/$0 ;;
  *)
    if [ -f "$0" ]; then
      script_path=$(pwd -P)/$0
    else
      script_path=$(command -v "$0") || { echo "[error] Could not locate this installer file." >&2; exit 1; }
    fi
    ;;
esac
script_dir=$(CDPATH= cd -- "$(dirname -- "$script_path")" && pwd -P) || exit 1
script_path=$script_dir/$(basename -- "$script_path")
marker='__VPNGATE_RUN_PAYLOAD_V1__'
payload_line=$(awk -v marker="$marker" '$0 == marker { print NR + 1; exit }' "$script_path")
if [ -z "$payload_line" ]; then
  echo "[error] Embedded installer payload marker is missing." >&2
  exit 1
fi

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpngate-connect-installer.XXXXXX") || {
  echo "[error] Could not create temporary extraction storage." >&2
  exit 1
}
cleanup() {
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if ! tail -n "+$payload_line" "$script_path" | tar -xz -C "$temp_dir"; then
  echo "[error] Could not extract the embedded installer runtime." >&2
  exit 1
fi
if [ ! -x "$temp_dir/AppRun" ]; then
  echo "[error] The embedded installer runtime is incomplete." >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  set --
else
  case "$1" in
    install|uninstall|verify|--uninstall|-u|--remove|-uninstall|--help|-h|--version)
      ;;
    *)
      set -- install "$@"
      ;;
  esac
fi

if "$temp_dir/AppRun" "$@"; then
  status=0
else
  status=$?
  echo "[error] VPN Gate Connect installer failed with exit code $status." >&2
fi
exit "$status"
STUB

marker='__VPNGATE_RUN_PAYLOAD_V1__'
{
  cat "$temp_dir/stub"
  printf '%s\n' "$marker"
  cat "$payload"
} > "$output"
chmod 0755 "$output"

# Refuse to ship an incomplete self-extractor.
if ! "$output" --help >/dev/null; then
  echo "[error] Generated .run file failed its help smoke test." >&2
  exit 1
fi

printf '[ok] Created single-file Linux installer: %s\n' "$output"
