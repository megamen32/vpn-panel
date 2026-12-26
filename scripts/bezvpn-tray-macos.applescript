-- Build with osacompile -o "$HOME/Applications/BezVPN Tray.app" scripts/bezvpn-tray-macos.applescript
-- Start the registered menu extra without changing the VPN connection.
do shell script "for name in com.bezrabotnyi.bezvpn-tray com.bezrabotnyi.bez-tray; do
    service=gui/$(id -u)/$name
    if launchctl print $service >/dev/null 2>&1; then
        exec launchctl kickstart $service
    fi
done
echo 'Служба трея BezVPN не установлена' >&2
exit 1"
