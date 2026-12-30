# Run via zig build test. Only disposable credentials here.
set -euo pipefail

bin=$1
driver=$2
fixture=$3

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

export HOME=$tmp XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
vault=$XDG_DATA_HOME/opsec/vault
cfg=$XDG_CONFIG_HOME/opsec/config.json

prompt() { timeout 60 "$driver" "$1" "$bin" "${@:2}"; }

reject() {
    local rc=0
    "$bin" "$@" </dev/null >"$tmp/out" 2>"$tmp/error" || rc=$?
    [[ $rc == 1 && ! -s $tmp/out ]]
}

test_cli() {
    status=$("$bin" status)
    case "$status" in
        $'binding: no vault\ndevice: accessible') hardware=1 ;;
        $'binding: no vault\ndevice: unavailable') hardware=0 ;;
        *) echo "Unexpected status output: $status" >&2; exit 1 ;;
    esac

    [[ $("$bin" gen | wc -c) == 32 ]]
    mkdir -p "$XDG_CONFIG_HOME/opsec"
    cat >"$cfg" <<'JSON'
    {
      "kdf": {"memory":19456,"iterations":2,"parallelism":1},
      "generator": {
        "default":{"length":5,"alphabet":"я"},
        "pin":{"length":6,"alphabet":"0123456789"},
        "bad":{"length":2,"alphabet":"aa"}
      }
    }
JSON

    [[ $("$bin" gen) == яяяяя && $("$bin" gen default) == яяяяя ]]
    [[ $("$bin" gen pin) =~ ^[0-9]{6}$ ]]
    reject gen bad
    reject gen missing

    reject get $'line\nbreak'
    reject tpm unbind

    if (( ! hardware )); then
        reject init
        grep -q /dev/tpmrm0 "$tmp/error"
        reason=$(<"$tmp/error")
        [[ ! -e $XDG_DATA_HOME ]]
    fi
}

test_recovery() {
    # Legacy password-only v1 fixture, key x, value 00 ff, password "secret".
    mkdir -p -m 700 "$XDG_DATA_HOME/opsec"
    install -m 600 "$fixture" "$vault"
    cp "$vault" "$tmp/saved"

    reject init
    reject ls
    grep -q recover "$tmp/error"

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

    # A valid password cannot authorize replacement of a damaged payload.
    cp "$tmp/saved" "$vault"
    truncate -s -1 "$vault"
    cp "$vault" "$tmp/damaged"
    prompt 1 recover -- secret
    cmp "$vault" "$tmp/damaged"

    rm "$vault"
    ln -s /dev/null "$vault"
    reject ls
    reject init
    rm "$vault"
}

test_hardware() {
    rmdir "$XDG_DATA_HOME/opsec" "$XDG_DATA_HOME"
    prompt 1 init -- example wrong
    prompt 1 init -- ''
    [[ ! -e $XDG_DATA_HOME ]]

    prompt 0 init -- example example
    [[ $(stat -c %a "$vault") == 600 && $(stat -c %a "$XDG_DATA_HOME/opsec") == 700 ]]
    [[ $("$bin" status) == 'binding: present'* ]]
    reject init
    "$bin" ls >"$tmp/out"
    [[ ! -s $tmp/out ]]

    printf ' \xff\x00\nsecret payload \r\n' >"$tmp/raw"
    "$bin" add z/a <"$tmp/raw"
    cp "$vault" "$tmp/saved"
    reject add z/a
    for cmd in get set del; do reject "$cmd" missing; done
    cmp "$vault" "$tmp/saved"
    "$bin" get z/a | cmp - "$tmp/raw"

    prompt 0 add a -- interactive
    [[ $("$bin" get a) == interactive ]]
    [[ $("$bin" ls) == $'a\nz/a' ]]
    prompt 0 set a -- changed
    [[ $("$bin" get a) == changed ]]

    "$bin" set a </dev/null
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
test_recovery
echo 'CLI tests passed'

if (( ! hardware )); then
    echo "Hardware TPM lifecycle SKIPPED ($reason)"
    exit 0
fi

test_hardware
echo 'Hardware TPM lifecycle passed'
