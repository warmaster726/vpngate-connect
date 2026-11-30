#!/bin/sh
# Build a genuine AppImage installer from a VPN Gate Connect AppDir.
set -eu

usage() {
  cat <<'EOF'
Usage: create-appimage-installer.sh <AppDir> <output.AppImage> <linuxdeploy.AppImage>

The generated .AppImage uses the standard AppImage runtime and embeds the
prebuilt VPN Gate Connect GUI and CLI. Double-clicking it opens the existing
graphical install, upgrade, and uninstall dialogs for the per-user app. The
normal installed application shortcut launches the GUI. No client archive is
downloaded and no separate installer application is left installed.
EOF
}

if [ "$#" -ne 3 ]; then
  usage >&2
  exit 2
fi

appdir=$1
output=$2
linuxdeploy=$3
case "$output" in
  *.AppImage) ;;
  *)
    echo "[error] Linux installer output must use the .AppImage extension: $output" >&2
    exit 1
    ;;
esac
if [ ! -x "$linuxdeploy" ]; then
  echo "[error] linuxdeploy AppImage is missing or not executable: $linuxdeploy" >&2
  exit 1
fi
if [ ! -d "$appdir" ] || [ ! -x "$appdir/AppRun" ]; then
  echo "[error] AppDir must contain an executable AppRun: $appdir" >&2
  exit 1
fi
for binary in "$appdir/usr/bin/vpngate" "$appdir/usr/bin/vpngate-gui"; do
  if [ ! -x "$binary" ] || [ -L "$binary" ]; then
    echo "[error] AppDir is missing a regular executable Desktop binary: $binary" >&2
    exit 1
  fi
done
icon="$appdir/usr/share/icons/hicolor/512x512/apps/vpngate-connect.png"
if [ ! -f "$icon" ] || [ -L "$icon" ]; then
  echo "[error] AppDir is missing the VPN Gate Connect application icon: $icon" >&2
  exit 1
fi
for helper in vpngate-installer vpngate-installer-gui; do
  if find "$appdir" -type f -name "$helper" -print -quit | grep -q .; then
    echo "[error] Refusing to package a separate installer application: $helper" >&2
    exit 1
  fi
done

output_dir=$(dirname -- "$output")
mkdir -p "$output_dir"
output_dir=$(CDPATH= cd -- "$output_dir" && pwd -P)
output="$output_dir/$(basename -- "$output")"
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpngate-appimage-build.XXXXXX")
cleanup() {
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

machine=$(uname -m)
case "$machine" in
  x86_64|amd64) ;;
  *)
    echo "[error] The click-to-run Linux installer is built for x86_64, not $machine." >&2
    exit 1
    ;;
esac
payload="$temp_dir/payload.tar.gz"
tar -czf "$payload" -C "$appdir" .

cat > "$temp_dir/stub" <<'STUB'
#!/bin/sh
# VPN Gate Connect Desktop installer script, launched by the AppImage AppRun.
set -eu

usage() {
  cat <<'EOF'
VPN Gate Connect Desktop installer

Usage:
  vpngate-installer-linux-x64.AppImage [--install-dir PATH] [--yes]
  vpngate-installer-linux-x64.AppImage --uninstall [--install-dir PATH]
  vpngate-installer-linux-x64.AppImage --help

Double-clicking this installer in a graphical desktop opens an install/upgrade/
uninstall dialog. In a terminal, a normal run installs the prebuilt GUI and CLI
for the current desktop user and creates an application shortcut that launches
the GUI. The installation is per-user; do not run this command with sudo. No
network access or client-archive download is required.

Graphical mode uses Zenity, YAD, or KDE's KDialog (with qdbus for progress).

Default application directory: $HOME/.local/opt/vpngate-connect
Default application menu:      $HOME/.local/share/applications
EOF
}

# File managers launch executable files without a controlling terminal. Keep
# terminal and scripted invocations on the existing non-interactive path.
gui_mode=0
if [ "$#" -eq 0 ] && [ ! -t 0 ] \
  && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
  gui_mode=1
fi

gui_backend=
if command -v zenity >/dev/null 2>&1; then
  gui_backend=zenity
elif command -v yad >/dev/null 2>&1; then
  gui_backend=yad
elif command -v kdialog >/dev/null 2>&1; then
  gui_backend=kdialog
fi

gui_error() {
  title=$1
  message=$2
  case "$gui_backend" in
    zenity)
      zenity --error --no-markup --title="$title" --text="$message" >/dev/null 2>&1 || true
      ;;
    yad)
      yad --error --no-markup --title="$title" --text="$message" --button=OK:0 >/dev/null 2>&1 || true
      ;;
    kdialog)
      kdialog --title "$title" --error "$message" >/dev/null 2>&1 || true
      ;;
    *)
      if command -v xmessage >/dev/null 2>&1; then
        xmessage -center -title "$title" "$message" >/dev/null 2>&1 || true
      elif command -v notify-send >/dev/null 2>&1; then
        notify-send -u critical "$title" "$message" >/dev/null 2>&1 || true
      fi
      ;;
  esac
}

gui_info() {
  title=$1
  message=$2
  case "$gui_backend" in
    zenity)
      zenity --info --no-markup --title="$title" --text="$message" >/dev/null 2>&1 || true
      ;;
    yad)
      yad --info --no-markup --title="$title" --text="$message" --button=OK:0 >/dev/null 2>&1 || true
      ;;
    kdialog)
      kdialog --title "$title" --msgbox "$message" >/dev/null 2>&1 || true
      ;;
  esac
}

gui_confirm() {
  title=$1
  message=$2
  yes_label=$3
  no_label=$4
  case "$gui_backend" in
    zenity)
      zenity --question --no-markup --title="$title" --text="$message" \
        --ok-label="$yes_label" --cancel-label="$no_label" >/dev/null 2>&1
      ;;
    yad)
      yad --question --no-markup --title="$title" --text="$message" \
        --button="$yes_label:0" --button="$no_label:1" >/dev/null 2>&1
      ;;
    kdialog)
      kdialog --title "$title" --yesno "$message" \
        --yes-label "$yes_label" --no-label "$no_label" >/dev/null 2>&1
      ;;
    *)
      return 1
      ;;
  esac
}

fail() {
  echo "[error] $*" >&2
  if [ "${gui_mode:-0}" -eq 1 ]; then
    gui_error "VPN Gate Connect Installer" "$*"
  fi
  exit 1
}

installer_appdir=${VPNGATE_APPDIR:-}
case "$installer_appdir" in
  /*) ;;
  *) fail 'AppImage runtime did not provide its application directory.' ;;
esac
[ -d "$installer_appdir" ] || fail 'The mounted AppImage application directory is missing.'
installer_script=$installer_appdir/usr/bin/vpngate-installer
payload_archive=$installer_appdir/usr/share/vpngate-connect-installer/payload.tar.gz
[ -f "$installer_script" ] || fail 'The AppImage installer script is missing.'
[ -f "$payload_archive" ] || fail 'The embedded Desktop payload is missing.'

mode=install
install_dir_override=
while [ "$#" -gt 0 ]; do
  case "$1" in
    install)
      mode=install
      ;;
    uninstall|--uninstall)
      mode=uninstall
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || fail "--install-dir requires a path."
      case "$2" in
        -*|'') fail "--install-dir requires an absolute path." ;;
      esac
      install_dir_override=$2
      shift
      ;;
    --yes)
      # The direct per-user install is non-interactive and has no privileged actions.
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      fail "Unknown option: $1 (use --help for usage)."
      ;;
  esac
  shift
done

home=${HOME:-}
case "$home" in
  /*) ;;
  *) fail "HOME must be an absolute path for a per-user install." ;;
esac
newline='
'
case "$home" in
  *"$newline"*) fail "HOME must not contain a newline." ;;
esac
if [ "$(id -u)" -eq 0 ]; then
  fail "Run the .AppImage file as the desktop user without sudo; it installs into that user's home directory."
fi

if [ -n "$install_dir_override" ]; then
  install_dir=$install_dir_override
else
  install_dir=$home/.local/opt/vpngate-connect
fi
case "$install_dir" in
  /*) ;;
  *) fail "Install directory must be an absolute path: $install_dir" ;;
esac
while [ "$install_dir" != "/" ] && [ "${install_dir%/}" != "$install_dir" ]; do
  install_dir=${install_dir%/}
done
case "$install_dir" in
  /|"$home") fail "Refusing to use the filesystem root or home directory as the install directory." ;;
esac
case "/$install_dir/" in
  *"/../"*|*"/./"*) fail "Install directory must not contain '.' or '..' path components." ;;
esac
case "$install_dir" in
  *"$newline"*) fail "Install directory must not contain a newline." ;;
esac

if [ -n "${XDG_DATA_HOME:-}" ] && [ "${XDG_DATA_HOME#/}" != "$XDG_DATA_HOME" ]; then
  data_home=$XDG_DATA_HOME
else
  data_home=$home/.local/share
fi
desktop_dir=$data_home/applications
desktop_file=$desktop_dir/vpngate-connect.desktop
install_marker='VPN Gate Connect Desktop installation marker v1'
desktop_marker='# VPNGATE_CONNECT_MANAGED_DESKTOP=1'

has_install_marker() {
  [ -f "$install_dir/.vpngate-connect-install" ] \
    && [ "$(cat "$install_dir/.vpngate-connect-install")" = "$install_marker" ]
}

gui_progress_zenity() {
  message=$1
  title=$2
  (
    percentage=0
    while [ ! -f "$gui_status_file" ]; do
      printf '#%s\n' "$message"
      if [ "$percentage" -lt 90 ]; then
        percentage=$((percentage + 5))
      fi
      printf '%s\n' "$percentage"
      sleep 0.3
    done
    printf '#Finishing up...\n100\n'
  ) | zenity --progress --no-cancel --auto-close \
    --title="$title" --text="$message" --percentage=0 >/dev/null 2>&1 || true
}

gui_progress_yad() {
  message=$1
  title=$2
  (
    percentage=0
    while [ ! -f "$gui_status_file" ]; do
      printf '#%s\n' "$message"
      if [ "$percentage" -lt 90 ]; then
        percentage=$((percentage + 5))
      fi
      printf '%s\n' "$percentage"
      sleep 0.3
    done
    printf '#Finishing up...\n100\n'
  ) | yad --progress --no-buttons --auto-close \
    --title="$title" --text="$message" --percentage=0 >/dev/null 2>&1 || true
}

gui_kdialog_wait_notice() {
  title=$1
  message=$2
  gui_info "$title" "$(printf '%s\n\n%s' "$message" \
    'The operation is running. Close this message; a completion dialog will appear when it finishes.')"
}

gui_progress_kdialog() {
  message=$1
  title=$2
  qdbus_command=
  for candidate in qdbus qdbus6 qdbus-qt5; do
    if command -v "$candidate" >/dev/null 2>&1; then
      qdbus_command=$(command -v "$candidate")
      break
    fi
  done
  if [ -z "$qdbus_command" ]; then
    gui_kdialog_wait_notice "$title" "$message"
    return 0
  fi

  progress_ref=$(kdialog --title "$title" --progressbar "$message" 100 2>/dev/null) || {
    gui_kdialog_wait_notice "$title" "$message"
    return 0
  }
  case "$progress_ref" in
    *" "*)
      progress_service=${progress_ref%% *}
      progress_object=${progress_ref#* }
      progress_object=${progress_object%% *}
      ;;
    *)
      gui_kdialog_wait_notice "$title" "$message"
      return 0
      ;;
  esac
  if [ -z "$progress_service" ] || [ -z "$progress_object" ]; then
    gui_kdialog_wait_notice "$title" "$message"
    return 0
  fi
  if ! "$qdbus_command" "$progress_service" "$progress_object" Set "" maximum 100 \
    >/dev/null 2>&1; then
    gui_kdialog_wait_notice "$title" "$message"
    return 0
  fi

  progress=0
  while [ ! -f "$gui_status_file" ]; do
    if [ "$progress" -lt 90 ]; then
      progress=$((progress + 5))
    fi
    if ! "$qdbus_command" "$progress_service" "$progress_object" \
      Set "" value "$progress" >/dev/null 2>&1; then
      break
    fi
    sleep 0.3
  done
  "$qdbus_command" "$progress_service" "$progress_object" Set "" value 100 \
    >/dev/null 2>&1 || true
  "$qdbus_command" "$progress_service" "$progress_object" close \
    >/dev/null 2>&1 || true
}

gui_run_operation() {
  action=$1
  case "$action" in
    install)
      worker_action=install
      progress_title='Installing VPN Gate Connect'
      progress_message='Installing or updating the app for this user...'
      ;;
    uninstall)
      worker_action=--uninstall
      progress_title='Removing VPN Gate Connect'
      progress_message='Removing the app and its managed shortcut...'
      ;;
    *)
      return 2
      ;;
  esac

  gui_temp=$(mktemp -d "${TMPDIR:-/tmp}/vpngate-connect-gui.XXXXXX") \
    || fail 'Could not create temporary installer state.'
  chmod 0700 "$gui_temp"
  gui_log_file=$gui_temp/operation.log
  gui_status_file=$gui_temp/status
  (
    if "$installer_script" "$worker_action" >"$gui_log_file" 2>&1; then
      operation_status=0
    else
      operation_status=$?
    fi
    printf '%s\n' "$operation_status" > "$gui_status_file"
  ) &
  gui_worker=$!

  case "$gui_backend" in
    zenity) gui_progress_zenity "$progress_message" "$progress_title" ;;
    yad) gui_progress_yad "$progress_message" "$progress_title" ;;
    kdialog) gui_progress_kdialog "$progress_message" "$progress_title" ;;
  esac
  wait "$gui_worker" 2>/dev/null || true
  operation_status=$(cat "$gui_status_file" 2>/dev/null || printf '1')

  if [ "$operation_status" = 0 ]; then
    rm -rf -- "$gui_temp"
    if [ "$action" = install ]; then
      gui_info 'VPN Gate Connect' "$(printf 'Installation complete.\n\nApp directory:\n%s\n\nThe application-menu shortcut is ready.' "$install_dir")"
      if gui_confirm 'VPN Gate Connect' 'Launch VPN Gate Connect now?' 'Launch' 'Not now'; then
        ( "$install_dir/AppRun" </dev/null >/dev/null 2>&1 & )
      fi
    else
      gui_info 'VPN Gate Connect' 'VPN Gate Connect and its managed application shortcut have been removed.'
    fi
    return 0
  fi

  operation_log=$(tail -n 20 "$gui_log_file" 2>/dev/null || true)
  [ -n "$operation_log" ] || operation_log='No diagnostic output was produced.'
  operation_message=$(printf 'The operation did not finish successfully. Details:\n\n%s' "$operation_log")
  rm -rf -- "$gui_temp"
  gui_error 'VPN Gate Connect Installer' "$operation_message"
  return 1
}

if [ "$gui_mode" -eq 1 ]; then
  [ -n "$gui_backend" ] || fail 'Click-to-install needs a desktop dialog tool: Zenity, YAD, or KDE KDialog. Install one from your distribution or run this installer in a terminal.'

  if [ ! -L "$install_dir" ] && has_install_marker; then
    upgrade_prompt=$(printf 'VPN Gate Connect is already installed at:\n%s\n\nUpgrade or repair it?' "$install_dir")
    if gui_confirm 'VPN Gate Connect' "$upgrade_prompt" 'Upgrade' 'More options'; then
      gui_action=install
    elif gui_confirm 'Uninstall VPN Gate Connect' \
      'Remove the managed application directory and application-menu shortcut?' \
      'Uninstall' 'Keep installed'; then
      gui_action=uninstall
    else
      exit 0
    fi
  else
    if [ -e "$install_dir" ] || [ -L "$install_dir" ]; then
      fail "Refusing to overwrite an unrecognized install directory: $install_dir"
    fi
    install_prompt=$(printf 'Install the GUI and CLI for this user?\n\nInstall location:\n%s' "$install_dir")
    if gui_confirm 'Install VPN Gate Connect' "$install_prompt" 'Install' 'Cancel'; then
      gui_action=install
    else
      exit 0
    fi
  fi

  if gui_run_operation "$gui_action"; then
    exit 0
  else
    exit 1
  fi
fi

if [ "$mode" = uninstall ]; then
  if [ -L "$install_dir" ] || [ ! -d "$install_dir" ]; then
    fail "VPN Gate Connect is not installed at $install_dir."
  fi
  has_install_marker || fail "Refusing to remove an unrecognized directory: $install_dir"
  rm -rf -- "$install_dir"
  if [ -L "$desktop_file" ]; then
    echo "[warn] Left a symbolic-link application shortcut untouched: $desktop_file" >&2
  elif [ -f "$desktop_file" ] && grep -Fqx "$desktop_marker" "$desktop_file"; then
    rm -f -- "$desktop_file"
  elif [ -e "$desktop_file" ]; then
    echo "[warn] Left an application shortcut not owned by this installer untouched: $desktop_file" >&2
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$desktop_dir" >/dev/null 2>&1 || true
  fi
  echo "[ok] VPN Gate Connect Desktop has been removed from $install_dir."
  exit 0
fi

if [ -L "$install_dir" ]; then
  fail "Refusing to install through a symbolic link: $install_dir"
fi
if [ -e "$install_dir" ]; then
  [ -d "$install_dir" ] || fail "Install path exists and is not a directory: $install_dir"
  has_install_marker || fail "Refusing to overwrite a directory not owned by this installer: $install_dir"
fi
if [ -L "$desktop_file" ]; then
  fail "Refusing to overwrite a symbolic-link application shortcut: $desktop_file"
elif [ -e "$desktop_file" ] && ! grep -Fqx "$desktop_marker" "$desktop_file"; then
  fail "Refusing to overwrite an application shortcut not owned by this installer: $desktop_file"
fi

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpngate-connect-installer.XXXXXX") \
  || fail "Could not create temporary extraction storage."
stage=
backup=
desktop_tmp=
cleanup() {
  if [ -n "$stage" ] && [ -d "$stage" ]; then
    rm -rf -- "$stage"
  fi
  if [ -n "$backup" ] && [ -d "$backup" ] && [ ! -e "$install_dir" ]; then
    mv -- "$backup" "$install_dir" || true
  fi
  if [ -n "$desktop_tmp" ] && [ -e "$desktop_tmp" ]; then
    rm -f -- "$desktop_tmp"
  fi
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if ! tar -xz -f "$payload_archive" -C "$temp_dir"; then
  fail "Could not unpack the embedded Desktop payload."
fi
for required in "$temp_dir/AppRun" "$temp_dir/usr/bin/vpngate" "$temp_dir/usr/bin/vpngate-gui"; do
  [ -x "$required" ] || fail "The embedded Desktop payload is incomplete: $required"
done
icon="$temp_dir/usr/share/icons/hicolor/512x512/apps/vpngate-connect.png"
[ -f "$icon" ] && [ ! -L "$icon" ] || fail "The embedded Desktop icon is missing: $icon"
for helper in vpngate-installer vpngate-installer-gui; do
  if find "$temp_dir" -type f -name "$helper" -print -quit | grep -q .; then
    fail "The embedded payload unexpectedly contains a separate installer application: $helper"
  fi
done

install_parent=$(dirname -- "$install_dir")
mkdir -p -- "$install_parent" "$desktop_dir"
stage=$(mktemp -d "$install_parent/.vpngate-connect-stage.XXXXXX") \
  || fail "Could not create a staging directory beside $install_dir."
cp -a "$temp_dir/." "$stage/"
printf '%s\n' "$install_marker" > "$stage/.vpngate-connect-install"
chmod 0644 "$stage/.vpngate-connect-install"
chmod 0755 "$stage"

if [ -e "$install_dir" ]; then
  backup="$install_dir.backup.$$"
  [ ! -e "$backup" ] && [ ! -L "$backup" ] || fail "Upgrade backup path already exists: $backup"
  mv -- "$install_dir" "$backup"
  if mv -- "$stage" "$install_dir"; then
    stage=
    rm -rf -- "$backup"
    backup=
  else
    mv -- "$backup" "$install_dir" || true
    backup=
    fail "Could not replace the existing VPN Gate Connect installation."
  fi
else
  mv -- "$stage" "$install_dir" || fail "Could not move the Desktop app into $install_dir."
  stage=
fi

escape_exec_path() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/%/%%/g'
}
escape_entry_value() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g'
}
exec_path=$(escape_exec_path "$install_dir/AppRun")
icon_path=$(escape_entry_value "$install_dir/usr/share/icons/hicolor/512x512/apps/vpngate-connect.png")
desktop_tmp=$(mktemp "$desktop_dir/.vpngate-connect.desktop.XXXXXX") \
  || fail "Could not create the VPN Gate Connect application shortcut."
cat > "$desktop_tmp" <<EOF
$desktop_marker
[Desktop Entry]
Type=Application
Name=VPN Gate Connect
Comment=Connect with VPN Gate relays
Exec="$exec_path"
Icon=$icon_path
Terminal=false
Categories=Network;Utility;
StartupNotify=true
EOF
chmod 0644 "$desktop_tmp"
mv -f -- "$desktop_tmp" "$desktop_file"
desktop_tmp=

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$desktop_dir" >/dev/null 2>&1 || true
fi

echo "[ok] VPN Gate Connect Desktop is installed at $install_dir."
echo "[ok] The VPN Gate Connect application shortcut launches the GUI."
exit 0
STUB

installer_appdir=$temp_dir/vpngate-connect-installer.AppDir
mkdir -p \
  "$installer_appdir/usr/bin" \
  "$installer_appdir/usr/share/applications" \
  "$installer_appdir/usr/share/icons/hicolor/512x512/apps" \
  "$installer_appdir/usr/share/vpngate-connect-installer"
install -m 0755 "$temp_dir/stub" "$installer_appdir/usr/bin/vpngate-installer"
install -m 0644 "$payload" \
  "$installer_appdir/usr/share/vpngate-connect-installer/payload.tar.gz"
install -m 0644 "$icon" "$installer_appdir/usr/share/icons/hicolor/512x512/apps/vpngate-connect.png"
cat > "$installer_appdir/AppRun" <<'APPRUN'
#!/bin/sh
set -eu
appdir=${APPDIR:-}
if [ -z "$appdir" ] || [ ! -d "$appdir" ]; then
  appdir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || {
    echo '[error] Could not locate the mounted VPN Gate Connect AppImage.' >&2
    exit 1
  }
else
  appdir=$(CDPATH= cd -- "$appdir" && pwd -P) || {
    echo '[error] Could not resolve the mounted VPN Gate Connect AppImage.' >&2
    exit 1
  }
fi
export VPNGATE_APPDIR="$appdir"
exec "$appdir/usr/bin/vpngate-installer" "$@"
APPRUN
chmod 0755 "$installer_appdir/AppRun"

cat > "$installer_appdir/usr/share/applications/vpngate-connect-installer.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=VPN Gate Connect Installer
Comment=Install, upgrade, or remove VPN Gate Connect
Exec=AppRun
Icon=vpngate-connect
Terminal=false
Categories=Network;
StartupNotify=true
DESKTOP
chmod 0644 "$installer_appdir/usr/share/applications/vpngate-connect-installer.desktop"

image_tmp=$temp_dir/vpngate-installer-linux-x64.AppImage
if ! APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 LDAI_OUTPUT="$image_tmp" \
  "$linuxdeploy" \
    --appdir "$installer_appdir" \
    --desktop-file "$installer_appdir/usr/share/applications/vpngate-connect-installer.desktop" \
    --icon-file "$installer_appdir/usr/share/icons/hicolor/512x512/apps/vpngate-connect.png" \
    --output appimage; then
  echo "[error] linuxdeploy could not create the Linux AppImage installer." >&2
  exit 1
fi
if [ ! -s "$image_tmp" ]; then
  echo "[error] linuxdeploy did not create the expected AppImage: $image_tmp" >&2
  exit 1
fi
chmod 0755 "$image_tmp"
mv -f -- "$image_tmp" "$output"

# The AppImage runtime must recognize and launch the embedded installer UI.
if ! APPIMAGE_EXTRACT_AND_RUN=1 "$output" --help >/dev/null; then
  echo "[error] Generated .AppImage failed its installer help smoke test." >&2
  exit 1
fi

printf '[ok] Created direct-install Linux AppImage: %s\n' "$output"
