# OPSEC

A CLI for storing secrets in one encrypted file on x86_64 Linux.
The vault uses TPM 2.0 for everyday access and a password for recovery.
The password generator works without a vault or TPM.

**Experimental.** Anyone with the vault file and access to the bound TPM
can unlock it without the recovery password. See [DESIGN.md](DESIGN.md)
for the security model and file format.

## Quick start

Build with Nix from the repository root.

```sh
nix build
export PATH="$PWD/result/bin:$PATH"
opsec status
```

With Zig 0.17.1, run `zig build --release=safe` and use `zig-out/bin/opsec`.

Run OPSEC as your normal user. If `status` reports `device: unavailable`,
check read and write access to `/dev/tpmrm0` before creating a vault.

```sh
opsec init
opsec gen | opsec add example
opsec ls
opsec get example | wc -c
```

`init` asks you to enter and confirm a recovery password. The last command
prints the size of the stored value without displaying the secret.

## Commands

| Command | Action |
| --- | --- |
| `init` | Create a vault and bind it to the local TPM. Refuses to overwrite a vault. |
| `status` | Check for a TPM binding and device access without unlocking the vault. |
| `add KEY` | Store a new value from stdin. |
| `set KEY` | Replace an existing value from stdin. |
| `get KEY` | Write the exact value to stdout. |
| `del KEY` | Delete an entry. |
| `ls` | List keys in byte order, one per line. |
| `gen [PROFILE]` | Generate a password. The default is 32 letters and digits. |
| `passwd` | Change the recovery password using the current password and bound TPM. |
| `recover` | Use the recovery password to bind the vault to the current TPM. |

`add` and `set` read one hidden line in a terminal. Pipes accept up to 1 MiB
of arbitrary bytes, including trailing newlines. **Empty input overwrites
the old value with an empty one** when using `set`, even if the previous
command in a pipeline failed.

`get` and `gen` never append a newline. Keep secrets out of key names,
which can appear in shell history.

## Backup and recovery

Back up `$XDG_DATA_HOME/opsec/vault` (default `~/.local/share/opsec/vault`).
Keep the recovery password separately.

After replacing the TPM, restore the file on a trusted machine and run
`opsec recover`. Your user must own the `opsec` directory (`0700`) and vault
file (`0600`). The data path cannot contain symlinks.

Both `recover` and `passwd` rotate the vault key. Old backups retain their
original password and TPM binding.

## Configuration

The optional config file is `$XDG_CONFIG_HOME/opsec/config.json`
(default `~/.config/opsec/config.json`). This example adds `opsec gen pin`.

```json
{
  "generator": {
    "pin": { "length": 6, "alphabet": "0123456789" }
  }
}
```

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
    settings.generator.pin = { length = 6; alphabet = "0123456789"; };
  };
}
```

## Tests

Run `zig build test` as your normal user. Use `nix develop` for the pinned
Zig toolchain. If OPSEC cannot open `/dev/tpmrm0`, the hardware tests print
`SKIPPED` and the rest of the suite can still pass.
