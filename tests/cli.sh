# Run via zig build test. Only disposable credentials here.
set -euo pipefail
umask 077

bin=$1
driver=$2
fixture=$3

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

export HOME=$tmp XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
dir="$tmp/private data/opsec"
vault=$dir/vault
cfg=$HOME/.config/opsec/config.json

prompt() { timeout 60 "$driver" "$1" "$bin" "${@:2}"; }

reject_input() {
    local rc=0
    "$bin" "$@" >"$tmp/out" 2>"$tmp/error" || rc=$?
    [[ $rc == 1 && ! -s $tmp/out ]]
}

reject() { reject_input "$@" </dev/null; }

test_cli() {
    "$bin" --help >"$tmp/help"
    grep -q '^  init DIR' "$tmp/help"
    "$bin" -h | cmp - "$tmp/help"
    [[ $("$bin" --version) == "opsec "* ]]
    reject init
    reject init relative
    grep -q 'absolute' "$tmp/error"
    reject status
    grep -q vault_dir "$tmp/error"
    mkdir -p "$HOME/.config/opsec"
    for path in 'relative' '/tmp/../other' '/tmp/abc\u0000def'; do
        printf '{"vault_dir":"%s"}' "$path" >"$cfg"
        reject status
        grep -q absolute "$tmp/error"
    done
    printf '{"vault_dir":"%s"}' "$dir" >"$cfg"
    status=$("$bin" status)
    case "$status" in
        $'binding: no vault\ndevice: accessible') hardware=1 ;;
        $'binding: no vault\ndevice: unavailable') hardware=0 ;;
        *) echo "Unexpected status output: $status" >&2; exit 1 ;;
    esac

    [[ $("$bin" gen) =~ ^[a-zA-Z0-9]{32}$ ]]
    mkdir -p "$HOME/.config/opsec"
    cat >"$cfg" <<JSON
    {
      "vault_dir":"$dir",
      "kdf": {"memory":19456,"iterations":2,"parallelism":1},
      "generator": {
        "default":{"length":5,"alphabet":"я"},
        "unicode":{"length":5,"alphabet":"яю"},
        "pin":{"length":6,"alphabet":"0123456789"},
        "bad":{"length":2,"alphabet":"aa"}
      }
    }
JSON

    reject gen
    grep -q 'two distinct symbols' "$tmp/error"
    reject gen default
    [[ $("$bin" gen unicode) =~ ^(я|ю){5}$ ]]
    [[ $("$bin" gen pin) =~ ^[0-9]{6}$ ]]
    reject gen bad
    reject gen missing

    reject get $'line\nbreak'
    reject tpm unbind
    for cmd in get del gen; do
        reject "$cmd" --allow-empty a
        grep -q 'usage:' "$tmp/error"
    done
    reject set --unknown a
    grep -q 'usage:' "$tmp/error"

    if (( ! hardware )); then
        reject init "$dir"
        grep -q /dev/tpmrm0 "$tmp/error"
        reason=$(<"$tmp/error")
        [[ ! -e "$tmp/private data" ]]
    fi
}

test_config() {
    # Accept a read-only symlink target, but check its permissions after opening.
    mv "$cfg" "$tmp/settings"
    ln -s "$tmp/settings" "$cfg"
    chmod 444 "$tmp/settings"
    [[ $("$bin" gen pin) =~ ^[0-9]{6}$ ]]
    for mode in 664 646; do
        chmod "$mode" "$tmp/settings"
        reject gen pin
        grep -q 'owned by you or root' "$tmp/error"
    done
    chmod 600 "$tmp/settings"
    mv "$tmp/settings" "$tmp/original"
    reject gen
    grep -q 'cannot read opsec/config.json' "$tmp/error"
    rm "$cfg"

    printf '%s' '{"kdf":{"iterations":1}}' >"$cfg"
    [[ $("$bin" gen | wc -c) == 32 ]]
    reject init "$dir"
    grep -q Argon2id "$tmp/error"
    reject passwd
    grep -q Argon2id "$tmp/error"
    printf '%s' '{"kdf":"invalid"}' >"$cfg"
    [[ $("$bin" gen | wc -c) == 32 ]]
    reject init "$dir"
    grep -q 'invalid opsec/config.json' "$tmp/error"
    mv "$tmp/original" "$cfg"
}

test_recovery() {
    # Legacy password-only v1 fixture, key x, value 00 ff, password "secret".
    mkdir -p -m 700 "$dir"
    install -m 600 "$fixture" "$vault"
    cp "$vault" "$tmp/saved"

    reject init "$dir"
    mv "$cfg" "$tmp/original"
    printf '{"vault_dir":"%s","input":{"trim_spaces":true,"trim_newline":true},"kdf":{"iterations":1}}' "$dir" >"$cfg"
    for cmd in add set; do
        reject "$cmd" x
        grep -q 'empty value refused' "$tmp/error"
        printf ' \t\r\n' | reject_input "$cmd" x
        grep -q 'empty value refused' "$tmp/error"
        reject "$cmd" --allow-empty x
        grep -q 'use opsec recover' "$tmp/error"
    done
    cmp "$vault" "$tmp/saved"

    # Vault commands require a readable configuration.
    printf '{' >"$cfg"
    reject gen
    grep -q 'invalid opsec/config.json' "$tmp/error"
    reject add x
    grep -q 'invalid opsec/config.json' "$tmp/error"
    reject ls
    grep -q 'invalid opsec/config.json' "$tmp/error"
    printf '{"vault_dir":"%s"}' "$dir" >"$cfg"
    for cmd in get del; do
        reject "$cmd" x
        grep -q 'use opsec recover' "$tmp/error"
    done
    reject ls
    grep -q 'use opsec recover' "$tmp/error"
    [[ $("$bin" status) == 'binding: absent'* ]]

    chmod 644 "$vault"
    reject status
    chmod 600 "$vault"

    prompt 1 recover -- wrong
    prompt 130 recover -- cancel
    if (( ! hardware )); then
        prompt 1 recover -- secret
    fi
    cmp "$vault" "$tmp/saved"

    if (( hardware )); then
        prompt 0 recover -- secret
        printf '\0\xff' >"$tmp/value"
        "$bin" get x | cmp - "$tmp/value"
    fi
    mv "$tmp/original" "$cfg"

    # A valid password cannot authorize replacement of a damaged payload.
    cp "$tmp/saved" "$vault"
    truncate -s -1 "$vault"
    cp "$vault" "$tmp/damaged"
    prompt 1 recover -- secret
    cmp "$vault" "$tmp/damaged"

    rm "$vault"
    ln -s /dev/null "$vault"
    reject ls
    reject init "$dir"
    rm "$vault"
}

test_hardware() {
    rmdir "$dir" "$tmp/private data"
    prompt 1 init "$dir" -- example wrong
    prompt 1 init "$dir" -- ''
    [[ ! -e "$tmp/private data" ]]

    prompt 0 init "$dir" -- example example
    [[ $(stat -c %a "$vault") == 600 && $(stat -c %a "$dir") == 700 ]]
    [[ $("$bin" status) == 'binding: present'* ]]
    reject init "$dir"
    "$bin" ls >"$tmp/out"
    [[ ! -s $tmp/out ]]

    printf ' \xff\x00\nsecret payload \r\n' >"$tmp/raw"
    "$bin" add z/a <"$tmp/raw"
    cp "$vault" "$tmp/saved"
    reject_input add z/a <"$tmp/raw"
    grep -q 'key already exists' "$tmp/error"
    for cmd in get set del; do
        reject_input "$cmd" missing <"$tmp/raw"
        grep -q 'key not found' "$tmp/error"
    done
    cmp "$vault" "$tmp/saved"
    "$bin" get z/a | cmp - "$tmp/raw"

    prompt 0 add a -- interactive
    [[ $("$bin" get a) == interactive ]]
    [[ $("$bin" ls) == $'a\nz/a' ]]
    prompt 0 set a -- changed
    [[ $("$bin" get a) == changed ]]

    cp "$vault" "$tmp/saved"
    reject set a
    reject add blank
    prompt 1 set a -- ''
    prompt 1 add blank -- ''
    mv "$cfg" "$tmp/original"
    printf '{"vault_dir":"%s","input":{"trim_spaces":true,"trim_newline":true}}' "$dir" >"$cfg"
    printf ' \t\r\n' | reject_input set a
    cmp "$vault" "$tmp/saved"
    [[ $("$bin" get a) == changed ]]
    printf ' \t\r\n' | "$bin" add --allow-empty blank
    "$bin" get blank >"$tmp/out"
    [[ ! -s $tmp/out ]]
    "$bin" del blank
    mv "$tmp/original" "$cfg"
    "$bin" set --allow-empty a </dev/null
    "$bin" get a >"$tmp/out"
    [[ ! -s $tmp/out ]]

    printf 'replacement' | "$bin" set a
    [[ $("$bin" get a) == replacement ]]
    "$bin" del a

    cp "$vault" "$tmp/saved"
    prompt 1 passwd -- example new wrong
    cmp "$vault" "$tmp/saved"

    prompt 0 passwd -- example new new
    cp "$vault" "$tmp/saved"
    prompt 1 recover -- example
    cmp "$vault" "$tmp/saved"

    prompt 0 recover -- new
    # The wrapped key slot must change even when recovering on the same TPM.
    if cmp -s -n 122 "$vault" "$tmp/saved"; then exit 1; fi
    "$bin" get z/a | cmp - "$tmp/raw"

    pids=()
    for i in 0 1 2 3; do
        "$bin" add "$i" <"$tmp/raw" &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    [[ $("$bin" ls) == $'0\n1\n2\n3\nz/a' ]]

    truncate -s -1 "$vault"
    reject get z/a
}

test_cli
test_config
test_recovery
echo 'CLI tests without hardware requirements passed'

if (( ! hardware )); then
    if [[ ${4:-} == --allow-missing-tpm ]]; then
        echo "Hardware TPM lifecycle SKIPPED ($reason)" >&2
        exit 0
    fi
    echo "Hardware TPM lifecycle FAILED: TPM required ($reason)" >&2
    exit 1
fi

test_hardware
echo 'Hardware TPM lifecycle passed'
