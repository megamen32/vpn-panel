export const macosRustBinaryPython = String.raw`def bez_rust_binary(override="BEZ_RUST_BIN"):
    package = Path("/Library/Application Support/BezVPN/runtime/bez")
    if os.geteuid() == 0:
        candidates = [package]
    else:
        candidates = []
        configured = os.environ.get(override)
        if configured:
            candidates.insert(0, Path(configured))
        candidates.extend([
            Path.home() / ".local/lib/bez-rust/bez",
            package,
        ])
    return next((path for path in candidates if path.is_file() and os.access(path, os.X_OK)), None)
`;

/** Shared trust check before executing packaged components, including Python libraries. */
export const macosPackageRuntimeGuardShell = String.raw`bez_runtime_entry_trusted() {
  local root="$1" current="$2" parent target hops=0
  while :; do
    if ! parent="$(cd -P -- "$(dirname "$current")" 2>/dev/null && pwd -P)"; then
      # The parent directory is not traversable by the current user, so the
      # entry cannot be modified by the user either. Keep the link when it
      # stays inside the package.
      case "$current" in "$root"/*) return 0 ;; *) return 1 ;; esac
    fi
    current="$parent/$(basename "$current")"
    case "$current" in "$root"/*) ;; *) return 1 ;; esac
    if [[ ! -L "$current" ]]; then [[ -e "$current" ]]; return; fi
    hops=$((hops + 1))
    (( hops <= 40 )) || return 1
    target="$(readlink "$current")" || return 1
    if [[ "$target" == /* ]]; then current="$target"; else current="$parent/$target"; fi
  done
}
bez_package_runtime_trusted() (
  local root="$1" package path metadata uid mode bad link
  package="$(dirname "$root")"
  for path in /Library "/Library/Application Support" "$package" "$root"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  # A root owned private directory such as the python bytecode cache cannot be
  # traversed by the desktop user and cannot be modified by the user either.
  # A traversal error must not reject the package, but every readable entry
  # must still be root owned and free of group or other write access.
  bad="$(find -P "$root" \( ! -user 0 -o \( ! -type l \( -perm -020 -o -perm -002 \) \) -o \( ! -type d ! -type f ! -type l \) \) -print -quit 2>/dev/null || true)"
  [[ -z "$bad" ]] || return 1
  while IFS= read -r -d '' link; do
    bez_runtime_entry_trusted "$root" "$link" || return 1
  done < <(find -P "$root" -type l -print0 2>/dev/null || true)
)
# A rejected package must name the exact defect, otherwise every action of the
# client fails with one opaque line and the user cannot repair it.
bez_package_runtime_diagnose() {
  local root="$1" bad path
  echo "bez: untrusted packaged runtime: $root must be root-owned, must not be writable by group or others, and must stay readable by the desktop user" >&2
  bad="$(find -P "$root" ! -user 0 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета принадлежит не root: $bad" >&2; fi
  bad="$(find -P "$root" -perm -020 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета доступен на запись группе: $bad" >&2; fi
  bad="$(find -P "$root" -perm -002 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета доступен на запись всем: $bad" >&2; fi
  for path in "$root" "$(dirname "$root")"; do
    [[ -r "$path" ]] || echo "bez: каталог недоступен текущему пользователю: $path" >&2
  done
  echo "bez: переустановите пакет Bez — установщик восстанавливает права пакета; вручную: sudo chown -R root:wheel '/Library/Application Support/BezVPN' && sudo chmod -R a+rX '/Library/Application Support/BezVPN/runtime'" >&2
}
`;

/** The fixed root proxy component must remain independent of the Python runtime. */
export const macosPrivilegedComponentGuardShell = String.raw`bez_privileged_component_trusted() (
  local component="$1" path metadata uid mode
  [[ "$component" == "/Library/Application Support/BezVPN/bez-network-control" ]] || return 1
  for path in /Library "/Library/Application Support" "/Library/Application Support/BezVPN"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  [[ -f "$component" && ! -L "$component" && -x "$component" ]] || return 1
  metadata="$(stat -f '%u:%Lp' "$component")" || return 1
  IFS=: read -r uid mode <<< "$metadata"
  [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 0022) == 0 ))
)
`;
