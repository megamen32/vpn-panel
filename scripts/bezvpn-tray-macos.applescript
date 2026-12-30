-- Build with osacompile -o "$HOME/Applications/BezVPN Tray.app" scripts/bezvpn-tray-macos.applescript
-- The same as the icon of BezVPN: opens the page and brings back what is not running.
do shell script "exec \"$HOME/.local/lib/bez-rust/current/bez\" web"
