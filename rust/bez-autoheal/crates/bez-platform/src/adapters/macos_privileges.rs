//! macOS privilege adapter.
//!
//! The old CLI installs one root-owned helper and then checks three harmless,
//! passwordless helper actions.  This module keeps the preparation of those
//! commands pure and makes the command runner the only system boundary.  A
//! non-zero check is a state observation and means that setup is needed.  A
//! failed setup or a failed post-setup check is an error.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_SUDO_PATH: &str = "/usr/bin/sudo";
pub const DEFAULT_PRIVILEGED_HELPER_PATH: &str =
    "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez";
pub const MACOS_INSTALL_GRANT_PREFIX: &str = "bezmac1.";
pub const MACOS_INSTALL_GRANT_TTL_SECONDS: u64 = 72 * 60 * 60;
const INSTALL_GRANT_PURPOSE: &[u8] = b"vpn-panel/macOS/install/GET:/install/bez/v1\0";
const MAX_ACCOUNT_ID: u64 = 9_223_372_036_854_775_807;
const MAX_GRANT_EXPIRY: u64 = 9_999_999_999;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivilegeAction {
    Check,
    NativeCheck,
    DnsGuardCheck,
}

impl PrivilegeAction {
    pub const REQUIRED: [Self; 3] = [Self::Check, Self::NativeCheck, Self::DnsGuardCheck];

    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::NativeCheck => "native-check",
            Self::DnsGuardCheck => "dns-guard-check",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosPrivilegePaths {
    pub sudo: PathBuf,
    pub helper: PathBuf,
}

impl MacosPrivilegePaths {
    pub fn new(sudo: impl Into<PathBuf>, helper: impl Into<PathBuf>) -> Self {
        Self {
            sudo: sudo.into(),
            helper: helper.into(),
        }
    }
}

impl Default for MacosPrivilegePaths {
    fn default() -> Self {
        Self::new(DEFAULT_SUDO_PATH, DEFAULT_PRIVILEGED_HELPER_PATH)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegeSetupPlan {
    pub cli_path: PathBuf,
}

impl PrivilegeSetupPlan {
    pub fn new(cli_path: impl Into<PathBuf>) -> Self {
        Self {
            cli_path: cli_path.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait CommandRunner {
    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, io::Error>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessCommandRunner;

impl CommandRunner for ProcessCommandRunner {
    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, io::Error> {
        let output = Command::new(&command.program)
            .args(&command.args)
            .output()?;
        Ok(CommandOutput {
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegeCheck {
    pub action: PrivilegeAction,
    pub available: bool,
    pub status: Option<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivilegeState {
    Installed,
    NeedsSetup { failed: Vec<PrivilegeAction> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegeStatus {
    pub checks: Vec<PrivilegeCheck>,
    pub state: PrivilegeState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivilegeEnsurePlan {
    AlreadyInstalled,
    RunSetup(PreparedCommand),
}

#[derive(Debug)]
pub enum MacosPrivilegesError {
    InvalidPlan {
        field: &'static str,
        message: String,
    },
    CommandSpawn {
        program: PathBuf,
        message: String,
    },
    CommandFailed {
        program: PathBuf,
        status: Option<i32>,
        stderr: String,
    },
    VerificationFailed {
        failed: Vec<PrivilegeAction>,
    },
    InvalidInstallGrant {
        message: String,
    },
}

impl std::fmt::Display for MacosPrivilegesError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPlan { field, message } => {
                write!(output, "invalid macOS privilege plan {field}: {message}")
            }
            Self::CommandSpawn { program, message } => {
                write!(output, "cannot run {}: {message}", program.display())
            }
            Self::CommandFailed {
                program,
                status,
                stderr,
            } => write!(
                output,
                "{} failed with status {:?}: {}",
                program.display(),
                status,
                stderr.trim()
            ),
            Self::VerificationFailed { failed } => {
                write!(output, "macOS privilege verification failed for ")?;
                for (index, action) in failed.iter().enumerate() {
                    if index > 0 {
                        write!(output, ", ")?;
                    }
                    write!(output, "{}", action.as_arg())?;
                }
                Ok(())
            }
            Self::InvalidInstallGrant { message } => {
                write!(output, "invalid macOS install grant: {message}")
            }
        }
    }
}

impl std::error::Error for MacosPrivilegesError {}

pub struct MacosPrivilegesAdapter<R = ProcessCommandRunner> {
    paths: MacosPrivilegePaths,
    runner: R,
}

impl MacosPrivilegesAdapter<ProcessCommandRunner> {
    pub fn new(paths: MacosPrivilegePaths) -> Self {
        Self {
            paths,
            runner: ProcessCommandRunner,
        }
    }
}

impl<R: CommandRunner> MacosPrivilegesAdapter<R> {
    pub fn with_runner(paths: MacosPrivilegePaths, runner: R) -> Self {
        Self { paths, runner }
    }

    pub fn status(&self) -> Result<PrivilegeStatus, MacosPrivilegesError> {
        let mut checks = Vec::with_capacity(PrivilegeAction::REQUIRED.len());
        for action in PrivilegeAction::REQUIRED {
            let command = prepare_check_command(&self.paths, action)?;
            let output = self.run(&command, false)?;
            checks.push(PrivilegeCheck {
                action,
                available: output.status == Some(0),
                status: output.status,
            });
        }

        let failed = checks
            .iter()
            .filter(|check| !check.available)
            .map(|check| check.action)
            .collect::<Vec<_>>();
        let state = if failed.is_empty() {
            PrivilegeState::Installed
        } else {
            PrivilegeState::NeedsSetup { failed }
        };
        Ok(PrivilegeStatus { checks, state })
    }

    pub fn apply(&self, command: &PreparedCommand) -> Result<CommandOutput, MacosPrivilegesError> {
        self.run(command, true)
    }

    fn run(
        &self,
        command: &PreparedCommand,
        fail_on_nonzero: bool,
    ) -> Result<CommandOutput, MacosPrivilegesError> {
        let output =
            self.runner
                .run(command)
                .map_err(|error| MacosPrivilegesError::CommandSpawn {
                    program: command.program.clone(),
                    message: error.to_string(),
                })?;
        if fail_on_nonzero && output.status != Some(0) {
            return Err(MacosPrivilegesError::CommandFailed {
                program: command.program.clone(),
                status: output.status,
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(output)
    }
}

pub fn prepare_check_command(
    paths: &MacosPrivilegePaths,
    action: PrivilegeAction,
) -> Result<PreparedCommand, MacosPrivilegesError> {
    validate_path("sudo", &paths.sudo)?;
    validate_path("helper", &paths.helper)?;
    Ok(PreparedCommand {
        program: paths.sudo.clone(),
        args: vec![
            OsString::from("-k"),
            OsString::from("-n"),
            paths.helper.clone().into_os_string(),
            OsString::from(action.as_arg()),
        ],
    })
}

pub fn prepare_setup_command(
    setup: &PrivilegeSetupPlan,
) -> Result<PreparedCommand, MacosPrivilegesError> {
    validate_path("cli_path", &setup.cli_path)?;
    Ok(PreparedCommand {
        program: setup.cli_path.clone(),
        args: vec![OsString::from("setup-privileges")],
    })
}

pub fn prepare_ensure_plan(
    status: &PrivilegeStatus,
    setup: &PrivilegeSetupPlan,
) -> Result<PrivilegeEnsurePlan, MacosPrivilegesError> {
    if status.state == PrivilegeState::Installed {
        return Ok(PrivilegeEnsurePlan::AlreadyInstalled);
    }
    Ok(PrivilegeEnsurePlan::RunSetup(prepare_setup_command(setup)?))
}

pub fn require_installed(status: &PrivilegeStatus) -> Result<(), MacosPrivilegesError> {
    match &status.state {
        PrivilegeState::Installed => Ok(()),
        PrivilegeState::NeedsSetup { failed } => Err(MacosPrivilegesError::VerificationFailed {
            failed: failed.clone(),
        }),
    }
}

fn validate_path(field: &'static str, path: &Path) -> Result<(), MacosPrivilegesError> {
    if path.as_os_str().is_empty() {
        return Err(MacosPrivilegesError::InvalidPlan {
            field,
            message: "path is empty".to_owned(),
        });
    }
    Ok(())
}

/// Inputs for the pure renderer that replaces `macosPrivilegeSetupShell`.
/// Script bodies are supplied by the caller because they belong to their own
/// migrated owners.  This module only assembles the already prepared payload.
pub struct PrivilegeSetupShellInput {
    pub hosts_script: String,
    pub native_xray_script: String,
    pub smart_dns_controller: String,
    pub smart_dns_preferences: String,
    pub direct_addresses: Vec<String>,
    pub os_exclusions: Vec<String>,
}

pub fn render_privilege_setup_shell(
    input: &PrivilegeSetupShellInput,
) -> Result<String, MacosPrivilegesError> {
    let direct_addresses = json_string_array(&input.direct_addresses);
    let os_exclusions = json_string_array(&input.os_exclusions);

    Ok(PRIVILEGE_SETUP_SHELL
        .replace("__HOSTS_SCRIPT__", input.hosts_script.trim_end())
        .replace(
            "__NATIVE_XRAY_SCRIPT__",
            input
                .native_xray_script
                .replace("__BEZ_NATIVE_PROTECTED__", &direct_addresses)
                .trim_end(),
        )
        .replace(
            "__SMART_DNS_SCRIPT__",
            input.smart_dns_controller.trim_end(),
        )
        .replace(
            "__SMART_DNS_PREFERENCES__",
            input.smart_dns_preferences.trim_end(),
        )
        .replace("__OS_EXCLUSIONS__", &os_exclusions)
        .replace("__DIRECT_ADDRESSES__", &direct_addresses))
}

fn json_string_array(values: &[String]) -> String {
    let mut output = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push('"');
        for character in value.chars() {
            match character {
                '"' => output.push_str("\\\""),
                '\\' => output.push_str("\\\\"),
                '\n' => output.push_str("\\n"),
                '\r' => output.push_str("\\r"),
                '\t' => output.push_str("\\t"),
                character if character <= '\u{1f}' => {
                    output.push_str(&format!("\\u{:04x}", character as u32));
                }
                character => output.push(character),
            }
        }
        output.push('"');
    }
    output.push(']');
    output
}

const PRIVILEGE_SETUP_SHELL: &str = r###"setup_privileges() {
  need_macos
  [[ $(id -u) -ne 0 ]] || die "run bez setup-privileges as your macOS user"
  local login
  login="$(id -un)"
  [[ "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || die "unsupported macOS account name"
  /usr/bin/sudo /bin/bash -s -- "$login" <<'BEZ_PRIVILEGE_SETUP'
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
login="$1"
[[ "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] && /usr/bin/id "$login" >/dev/null
helper_dir=/Library/PrivilegedHelperTools
support="/Library/Application Support/BezVPN"
helper="$helper_dir/com.bezrabotnyi.bez"
policy=/private/etc/sudoers.d/zz-bez-vpn
stage="$(mktemp -d /private/var/tmp/bez-privileges.XXXXXXXX)"
trap 'rm -rf "$stage"' EXIT

cat > "$stage/helper" <<'BEZ_HELPER'
#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
support="/Library/Application Support/BezVPN"
plist=/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist
service=system/com.bezrabotnyi.bez-vpn
[[ $# -eq 1 && "$(id -u)" -eq 0 ]] || exit 2
case "$1" in
  check) exit 0 ;;
  native-check) [[ -r "$support/native-xray.py" ]]; exit ;;
  native-fd) exec /usr/bin/python3 -I "$support/native-xray.py" lend ;;
  dns-port-check|dns-guard-check) [[ -r "$support/smart-dns.py" && -x "$support/smart-dns-preferences" ]]; exit ;;
  dns-on|dns-off|dns-service-on|dns-service-off|dns-sync-hosts|dns-health-config) exec /usr/bin/python3 -I "$support/smart-dns.py" "${1#dns-}" ;;
  hosts-vpn2|hosts-vusa|hosts-fin|hosts-off) exec /bin/bash "$support/hosts" "${1#hosts-}" ;;
  vpn-off)
    if launchctl print "$service" >/dev/null 2>&1; then launchctl bootout "$service"; fi
    rm -f "$plist"
    ;;
  vpn-on)
    IFS= read -r -t 2 port
    [[ "$port" =~ ^[0-9]{4,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) || exit 2
    port="$((10#$port))"
    nc -z -G 1 127.0.0.1 "$port" || { echo "bez: local Xray SOCKS listener is unavailable" >&2; exit 1; }
    tmp="$(mktemp -d "$support/.tun.XXXXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    sed "s/__SOCKS_PORT__/$port/g" "$support/tun-template.json" > "$tmp/tun.json"
    "$support/sing-box" check -c "$tmp/tun.json" >/dev/null
    cat > "$tmp/tun.plist" <<'BEZ_TUN_PLIST'
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>Label</key><string>com.bezrabotnyi.bez-vpn</string>
<key>ProgramArguments</key><array><string>/Library/Application Support/BezVPN/sing-box</string><string>run</string><string>-c</string><string>/Library/Application Support/BezVPN/vpn-tun.json</string></array>
<key>RunAtLoad</key><false/><key>KeepAlive</key><false/>
<key>StandardOutPath</key><string>/Library/Logs/BezVPN-tun.log</string><key>StandardErrorPath</key><string>/Library/Logs/BezVPN-tun.log</string>
</dict></plist>
BEZ_TUN_PLIST
    plutil -lint "$tmp/tun.plist" >/dev/null
    if launchctl print "$service" >/dev/null 2>&1; then
      if cmp -s "$tmp/tun.json" "$support/vpn-tun.json" && launchctl print "$service" | grep -q 'state = running'; then exit 0; fi
      launchctl bootout "$service"
    fi
    mv "$tmp/tun.json" "$support/vpn-tun.json"
    install -m 644 "$tmp/tun.plist" /Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist
    if ! launchctl enable "$service" || ! launchctl bootstrap system /Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist || ! launchctl kickstart "$service"; then
      launchctl bootout "$service" >/dev/null 2>&1 || true
      rm -f /Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist
      exit 1
    fi
    for _ in 1 2 3 4 5; do
      sleep 1
      if launchctl print "$service" | grep -q 'state = running'; then exit 0; fi
    done
    launchctl bootout "$service" >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist
    echo "bez: VPN tunnel did not start; see /Library/Logs/BezVPN-tun.log" >&2
    exit 1
    ;;
  *) exit 2 ;;
esac
BEZ_HELPER

cat > "$stage/native.in" <<'BEZ_NATIVE_PY'
__NATIVE_XRAY_SCRIPT__
BEZ_NATIVE_PY
sed "s/__BEZ_NATIVE_UID__/$(/usr/bin/id -u "$login")/" "$stage/native.in" > "$stage/native-xray.py"
cat > "$stage/smart-dns.py" <<'BEZ_SMART_DNS_PY'
__SMART_DNS_SCRIPT__
BEZ_SMART_DNS_PY
cat > "$stage/smart-dns.swift" <<'BEZ_SMART_DNS_SWIFT'
__SMART_DNS_PREFERENCES__
BEZ_SMART_DNS_SWIFT
/usr/bin/swiftc -module-cache-path "$stage/swift-cache" "$stage/smart-dns.swift" -o "$stage/smart-dns-preferences"

cat > "$stage/hosts" <<'BEZ_MANAGED_HOSTS'
__HOSTS_SCRIPT__
BEZ_MANAGED_HOSTS
cat > "$stage/tun-template.json" <<'BEZ_TUN_CONFIG'
{
  "log": {"level": "warn", "timestamp": true},
  "inbounds": [{"type":"tun","tag":"tun-in","mtu":1500,"address":["172.19.0.1/30"],"auto_route":true,"route_exclude_address":__OS_EXCLUSIONS__,"strict_route":false,"stack":"system"}],
  "outbounds": [{"type":"socks","tag":"bez-xray","server":"127.0.0.1","server_port":__SOCKS_PORT__},{"type":"direct","tag":"direct"}],
  "route": {"rules":[{"inbound":["tun-in"],"action":"sniff"},{"process_name":["xray"],"outbound":"direct"},{"ip_cidr":__DIRECT_ADDRESSES__,"outbound":"direct"}],"final":"bez-xray","auto_detect_interface":true}
}
BEZ_TUN_CONFIG
printf '%s ALL=(root) NOPASSWD: %s vpn-on, %s vpn-off, %s hosts-vpn2, %s hosts-vusa, %s hosts-fin, %s hosts-off, %s check\n' "$login" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" > "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s native-check, %s native-fd\n' "$login" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-port-check, %s dns-guard-check, %s dns-on, %s dns-off\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-service-on, %s dns-service-off, %s dns-sync-hosts, %s dns-health-config\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
/usr/sbin/visudo -cf "$stage/sudoers"
version=1.13.14
case "$(uname -m)" in
  arm64) arch=arm64; expected=73e8967b0fc08e17bce4263ca56ebc394822401a16497a1c4e02316c888202ab ;;
  x86_64) arch=amd64; expected=5245d645e847f90bb708da74bc020ae078c28489690756419685c04f56b4e3bb ;;
  *) exit 2 ;;
esac
for dir in "$helper_dir" "$support" /private/etc/sudoers.d; do
  [[ ! -L "$dir" ]] || exit 1
  if [[ ! -d "$dir" ]]; then install -d -o root -g wheel -m 755 "$dir"; fi
  [[ "$(stat -f '%u' "$dir")" == 0 ]] || exit 1
done
if [[ "$(stat -f '%u:%Lp' "$support")" == "0:755" &&
      -x "$support/sing-box" && ! -L "$support/sing-box" &&
      "$(stat -f '%u:%Lp' "$support/sing-box")" == "0:755" &&
      "$("$support/sing-box" version | awk 'NR == 1 { print }')" == "sing-box version $version" ]]; then
  echo "bez: using the installed sing-box $version"
else
  asset="sing-box-$version-darwin-$arch"
  curl -q -fsSL --connect-timeout 8 --max-time 90 "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset.tar.gz" -o "$stage/sing-box.tgz"
  actual="$(shasum -a 256 "$stage/sing-box.tgz" | awk '{print $1}')"
  [[ "$actual" == "$expected" ]] || { echo "bez: sing-box SHA-256 verification failed" >&2; exit 1; }
  tar -xOzf "$stage/sing-box.tgz" "$asset/sing-box" > "$stage/sing-box"
  [[ -s "$stage/sing-box" ]]
fi
install_root() {
  local mode="$1" source="$2" target="$3" temporary
  temporary="$(mktemp "$target.XXXXXXXX")"
  install -o root -g wheel -m "$mode" "$source" "$temporary"
  mv -f "$temporary" "$target"
}
if [[ -f "$stage/sing-box" ]]; then install_root 0755 "$stage/sing-box" "$support/sing-box"; fi
install_root 0700 "$stage/hosts" "$support/hosts"
install_root 0644 "$stage/tun-template.json" "$support/tun-template.json"
install_root 0644 "$stage/native-xray.py" "$support/native-xray.py"
install_root 0644 "$stage/smart-dns.py" "$support/smart-dns.py"
install_root 0755 "$stage/smart-dns-preferences" "$support/smart-dns-preferences"
install_root 0755 "$stage/helper" "$helper"
install_root 0440 "$stage/sudoers" "$policy"
BEZ_PRIVILEGE_SETUP
  for action in check native-check dns-guard-check; do
    /usr/bin/sudo -k -n "$PRIVILEGED_HELPER" "$action" || die "passwordless Bez helper check failed ($action); check the sudoers rule order"
  done
  echo "bez: системные команды настроены; повторный пароль для Smart DNS и VPN не требуется"
}
"###;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstallGrantIssueInput<'a> {
    pub account_id: &'a str,
    pub subscription_token: &'a str,
    pub now: u64,
    pub ttl_seconds: u64,
    pub nonce: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallGrantClaims {
    pub account_id: String,
    pub expires_at: u64,
}

pub fn issue_install_grant(
    input: &InstallGrantIssueInput<'_>,
) -> Result<String, MacosPrivilegesError> {
    validate_issue_input(input)?;
    let expires_at = input.now + input.ttl_seconds;
    let nonce = base64url_encode(&input.nonce);
    let payload = format!("{}.{}.{}", input.account_id, expires_at, nonce);
    let mac = hmac_sha256(
        input.subscription_token.as_bytes(),
        &[INSTALL_GRANT_PURPOSE, payload.as_bytes()].concat(),
    );
    Ok(format!(
        "{MACOS_INSTALL_GRANT_PREFIX}{payload}.{}",
        hex_encode(&mac)
    ))
}

pub fn verify_install_grant(
    grant: &str,
    subscription_token: &str,
    now: u64,
) -> Result<InstallGrantClaims, MacosPrivilegesError> {
    if grant.len() > 128 {
        return Err(invalid_grant("grant is too long"));
    }
    let body = grant
        .strip_prefix(MACOS_INSTALL_GRANT_PREFIX)
        .ok_or_else(|| invalid_grant("invalid prefix"))?;
    let fields = body.split('.').collect::<Vec<_>>();
    if fields.len() != 4 {
        return Err(invalid_grant("invalid field count"));
    }
    let account_id = fields[0];
    let expiry = fields[1];
    let nonce = fields[2];
    let mac = fields[3];
    if !valid_account_id(account_id)
        || !expiry.bytes().all(|byte| byte.is_ascii_digit())
        || expiry.is_empty()
        || expiry.len() > 10
        || !valid_nonce(nonce)
        || mac.len() != 64
        || !mac
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid_grant("invalid field format"));
    }
    let expires_at = expiry
        .parse::<u64>()
        .map_err(|_| invalid_grant("invalid expiry"))?;
    if expires_at <= now || expires_at - now > MACOS_INSTALL_GRANT_TTL_SECONDS {
        return Err(invalid_grant(
            "grant is expired or outside the allowed lifetime",
        ));
    }
    let payload = format!("{account_id}.{expiry}.{nonce}");
    let expected = hmac_sha256(
        subscription_token.as_bytes(),
        &[INSTALL_GRANT_PURPOSE, payload.as_bytes()].concat(),
    );
    let supplied = hex_decode(mac).ok_or_else(|| invalid_grant("invalid signature"))?;
    if !constant_time_equal(&expected, &supplied) {
        return Err(invalid_grant("signature mismatch"));
    }
    Ok(InstallGrantClaims {
        account_id: account_id.to_owned(),
        expires_at,
    })
}

fn validate_issue_input(input: &InstallGrantIssueInput<'_>) -> Result<(), MacosPrivilegesError> {
    if !valid_account_id(input.account_id) {
        return Err(invalid_grant("invalid account id"));
    }
    if input.subscription_token.is_empty()
        || input.ttl_seconds == 0
        || input.ttl_seconds > MACOS_INSTALL_GRANT_TTL_SECONDS
        || input.now > MAX_GRANT_EXPIRY.saturating_sub(input.ttl_seconds)
    {
        return Err(invalid_grant("invalid issue parameters"));
    }
    Ok(())
}

fn invalid_grant(message: &str) -> MacosPrivilegesError {
    MacosPrivilegesError::InvalidInstallGrant {
        message: message.to_owned(),
    }
}

fn valid_account_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 19
        && value.as_bytes()[0] != b'0'
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u64>()
            .map_or(false, |id| id <= MAX_ACCOUNT_ID)
}

fn valid_nonce(value: &str) -> bool {
    value.len() == 22
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let value = u32::from(bytes[index]) << 16
            | u32::from(bytes[index + 1]) << 8
            | u32::from(bytes[index + 2]);
        output.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        output.push(ALPHABET[(value & 63) as usize] as char);
        index += 3;
    }
    let remainder = bytes.len() - index;
    if remainder == 1 {
        let value = u32::from(bytes[index]) << 16;
        output.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 63) as usize] as char);
    } else if remainder == 2 {
        let value = u32::from(bytes[index]) << 16 | u32::from(bytes[index + 1]) << 8;
        output.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 6) & 63) as usize] as char);
    }
    output
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0xf) as usize] as char);
    }
    output
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| Some((hex_value(pair[0])? << 4) | hex_value(pair[1])?))
        .collect()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut padded_key = [0u8; 64];
    if key.len() > 64 {
        padded_key[..32].copy_from_slice(&sha256(key));
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(padded_key.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(padded_key.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn sha256(message: &[u8]) -> [u8; 32] {
    const INITIAL: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const ROUND: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let bit_length = (message.len() as u64).wrapping_mul(8);
    let padded_len = ((message.len() + 9).div_ceil(64)) * 64;
    let mut padded = vec![0u8; padded_len];
    padded[..message.len()].copy_from_slice(message);
    padded[message.len()] = 0x80;
    padded[padded_len - 8..].copy_from_slice(&bit_length.to_be_bytes());

    let mut state = INITIAL;
    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                chunk[index * 4],
                chunk[index * 4 + 1],
                chunk[index * 4 + 2],
                chunk[index * 4 + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut working = state;
        for index in 0..64 {
            let s1 = working[4].rotate_right(6)
                ^ working[4].rotate_right(11)
                ^ working[4].rotate_right(25);
            let choice = (working[4] & working[5]) ^ ((!working[4]) & working[6]);
            let temp1 = working[7]
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(ROUND[index])
                .wrapping_add(words[index]);
            let s0 = working[0].rotate_right(2)
                ^ working[0].rotate_right(13)
                ^ working[0].rotate_right(22);
            let majority =
                (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let temp2 = s0.wrapping_add(majority);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(temp1);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = temp1.wrapping_add(temp2);
        }
        for index in 0..8 {
            state[index] = state[index].wrapping_add(working[index]);
        }
    }

    let mut output = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}
