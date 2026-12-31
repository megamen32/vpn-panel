# Source only after bootstrapping the fixed pinned package binary and after
# native verification of this library (exact uid, mode and single link).
protected_metadata() (
    set +x
    [ "$#" -eq 4 ] || exit 1
    caller=$(id -u 2>/dev/null) || exit 1
    [ "$caller" = "$2" ] || exit 1
    # The trusted startup entrypoint assigns metadata_tool to its literal
    # verified package binary; no PATH lookup or request-selected command.
    [ -n "${metadata_tool:-}" ] || exit 1
    "$metadata_tool" verify-protected-metadata "$@" >/dev/null 2>&1
)
