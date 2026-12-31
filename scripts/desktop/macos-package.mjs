// The two scripts of the Mac package. macos-setup.sh is the system part: the
// package runs it, and the client keeps it as `bezvpn-setup` for repairs.
import {readFileSync} from "node:fs";

const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";

/**
 * The package also sets the client up for the person at the computer. A new one
 * signs in with the code that the site put into the name of the package ($1), an
 * existing one is updated and keeps its account. The client shows a failure
 * itself, and the application repeats the step, so the package stays installed.
 * Expects console_user and console_uid from the system part.
 */
export function macosSetupForPerson(site) {
  return `# The application had another name before 1.5.0.
if [[ -d '/Applications/Bez.app' && ! -L '/Applications/Bez.app' ]] && /usr/bin/grep -Fq com.bezrabotnyi.bez.setup '/Applications/Bez.app'/Contents/Info.plist; then
  /bin/rm -rf '/Applications/Bez.app'
fi
'/bin/launchctl' asuser "$console_uid" '/usr/bin/sudo' -u "$console_user" -H '/Library/Application Support/BezVPN/runtime/bezvpn' setup --package "$1" ${quote(site)} &&
  /bin/rm -f '/private/etc/sudoers.d/zz-bez-vpn' '/Library/PrivilegedHelperTools/com.bezrabotnyi.bez' ||
  echo "BezVPN: open BezVPN from Applications to finish"
`;
}

export function macosPackagePostinstall({site} = {}) {
  const system = readFileSync(new URL("./macos-setup.sh", import.meta.url), "utf8");
  return site ? system + macosSetupForPerson(site) : system;
}
