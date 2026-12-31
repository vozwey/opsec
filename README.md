# OPSEC

A CLI for storing secrets in one encrypted file on x86_64 Linux.
The vault uses TPM 2.0 for everyday access and a password for recovery.
The password generator works without a vault or TPM.

**Experimental.** Anyone with the vault file and access to the bound TPM
can unlock it without the recovery password. Only grant both to trusted
users and processes.

## Quick start

Build with Nix from the repository root.

```sh
nix build
export PATH="$PWD/result/bin:$PATH"
opsec --help
```

With Zig 0.17.1, run `zig build --release=safe` and use `zig-out/bin/opsec`.

Run OPSEC as your normal user. If the TPM is unavailable,
check read and write access to `/dev/tpmrm0` before creating a vault.

```sh
opsec init "$HOME/.opsec"
# Set vault_dir in ~/.config/opsec/config.json as shown below before continuing.
opsec status
opsec gen | opsec add example
opsec ls
opsec get example | wc -c
```

`init` asks you to enter and confirm a recovery password. The last command
prints the size of the stored value without displaying the secret.

## Commands

| Command | Action |
| --- | --- |
| `--help`, `-h` | Show commands and options. |
| `--version` | Print the program version. |
| `init DIR` | Create a vault and bind it to the local TPM. Refuses to overwrite a vault. |
| `status` | Check for a TPM binding and device access without unlocking the vault. |
| `add [--allow-empty] KEY` | Store a new value from stdin. |
| `set [--allow-empty] KEY` | Replace an existing value from stdin. |
| `get KEY` | Write the exact value to stdout. |
| `del KEY` | Delete an entry. |
| `ls` | List keys in byte order, one per line. |
| `gen [PROFILE]` | Generate a password. The default is 32 letters and digits. |
| `passwd` | Change the recovery password using the current password and bound TPM. |
| `recover` | Use the recovery password to bind the vault to the current TPM. |

`add` and `set` read one hidden line in a terminal. Pipes accept up to 1 MiB
of arbitrary bytes, including trailing newlines. Both commands reject empty
values after any configured trimming, leaving the vault unchanged.
To intentionally store an empty value, use `opsec set --allow-empty KEY </dev/null`
or `opsec add --allow-empty KEY </dev/null`.

OPSEC cannot see the exit status of an upstream command. A failed producer
can still send a nonempty partial value. If completeness matters, verify the
producer succeeded before passing its output to OPSEC.

`get` and `gen` never append a newline. Keep secrets out of key names,
which can appear in shell history.

## Backup and recovery

Back up the file named `vault` inside the configured directory.
Keep the recovery password separately.

After replacing the TPM, restore the file on a trusted machine and run
`opsec recover`. Your user must own the vault directory (`0700`) and vault
file (`0600`). The data path cannot contain symlinks.

Both `recover` and `passwd` rotate the vault key. Old backups retain their
original password and TPM binding.

## Configuration

OPSEC always reads `$HOME/.config/opsec/config.json` regardless of XDG variables. It must be a regular file owned by
you or root, with no group or other write permissions. Symlinks are allowed.
OPSEC checks the opened target. Keep the parent directories and links trusted.

`init DIR` creates missing directories and writes `DIR/vault`. It leaves the
configuration untouched. Create the config file or add `vault_dir` to it before
opening the vault. Use an absolute directory path without symlinks or `..`.
OPSEC does not expand `~` or environment variables. Replace `/home/alice` below
with your home directory. For an existing vault, use its current directory
(for example `/home/alice/.local/share/opsec`) and skip `init`.

Only `init` and `gen` can run without a config file among the commands.
Each command validates the sections it uses. This example adds `opsec gen pin`.

```json
{
  "vault_dir": "/home/alice/.opsec",
  "generator": {
    "pin": { "length": 6, "alphabet": "0123456789" }
  }
}
```

- `generator` profiles require at least two distinct Unicode code points and
  no duplicates. A custom `default` replaces the built-in profile.
- `input.trim_newline` and `input.trim_spaces` default to `false`. When enabled,
  OPSEC removes one final LF or CRLF first, then trims spaces and tabs.
- `kdf` controls Argon2id for `init` and `passwd`. The defaults are
  `memory = 524288` KiB, `iterations = 5` and `parallelism = 4`.

### Home Manager

With the flake available as `inputs.opsec`, this installs OPSEC and writes
the same configuration. Keep secrets out of Nix settings.

```nix
{
  imports = [ inputs.opsec.homeManagerModules.default ];

  programs.opsec = {
    enable = true;
    settings.vault_dir = "/home/alice/.opsec";
    settings.generator.pin = { length = 6; alphabet = "0123456789"; };
  };
}
```

## Tests

Run `zig build test` as your normal user with access to `/dev/tpmrm0`.
Use `nix develop` for the pinned Zig toolchain. The full suite fails if
OPSEC cannot open the TPM.

For a partial run without a TPM, use `zig build test -Dallow-missing-tpm=true`.
The Nix package check uses this option for sandboxed builds. It prints
`SKIPPED` when the TPM is unavailable. If the device opens, hardware tests
still run and failures are fatal. Run the full suite on the host before release.
