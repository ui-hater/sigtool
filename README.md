# sigtool

Sign and verify tar archives with ed25519.

sigtool appends a signature to the end of an archive, so the signed file is still
the same archive with a small trailer attached. To extract, sigtool checks the
signature against your list of trusted keys and only passes the original bytes to
the system `tar` if the check passes.

```
[ original archive bytes ][ 64-byte ed25519 signature ][ "STSG" ]
```

The signature covers only the original archive bytes.

## Requirements

- Linux or another Unix-like system (sigtool uses Unix file permissions)
- Rust with edition 2024 support (1.85 or newer) to build
- `tar` on your `PATH` to extract
- For compressed archives, the matching program: `gzip`, `bzip2`, `xz`, `zstd`,
  `lz4`, `lzip` or `lzma`

## Installation

```sh
cargo install --path .
```

Or build it with `cargo build --release` and use `target/release/sigtool`.

## Usage

### Setting up a signing key

```sh
sigtool genkey            # writes ~/.sigtool/keys/secret.key
sigtool pubkey show       # prints your public key as hex
```

`genkey` won't replace a key that already exists. Pass `--force` to overwrite
it, but anything you signed with the old key will no longer verify for people
who trust only the old public key.

### Signing an archive

```sh
tar -czf release.tar.gz project/
sigtool sign release.tar.gz
```

`sign` **changes the file in place** by appending the signature. A file can only
be signed once.

### Trusting other signers

Each person shares the output of `sigtool pubkey show`. You add their key under a
name of your choice:

```sh
sigtool trust add alice 3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29
sigtool trust list
sigtool trust remove alice
```

To verify your own archives, add your own public key too:

```sh
sigtool trust add me "$(sigtool pubkey show)"
```

### Verifying and extracting

```sh
sigtool verify release.tar.gz     # valid signature from 'alice'
sigtool extract release.tar.gz    # verifies, then extracts into the current directory
```

Both commands fail if the file isn't signed, has been modified, or was signed by
a key that isn't in your trust store. `extract` detects compression from the
archive's leading bytes and doesn't extract anything unless the signature is
valid.

## Files

| Path | Contents |
| --- | --- |
| `~/.sigtool/keys/secret.key` | Your private signing key as hex (directory `0700`, file `0600`) |
| `~/.sigtool/trust/<name>.pub` | One trusted public key as hex per file |

Keep `secret.key` private. Anyone who has it can sign archives as you.

## Notes and limitations

- A signed archive is still a valid archive, but other tools may warn about the
  trailing bytes. Use `sigtool extract` to remove them cleanly.
- The signature doesn't include a signer name, a timestamp or a file name. It
  only proves that a trusted key signed these exact bytes.
- `extract` loads the whole archive into memory.
- Names in the trust store can't be empty, contain `/` or start with `.`.

## Development

```sh
cargo build
cargo test
cargo fmt --check
```

The tests use in-memory keys and temporary directories and never touch
`~/.sigtool`. The extraction tests need `tar`, `gzip`, `bzip2`, `xz` and `zstd`
to be installed. CI runs the same three commands on every push and pull request.

## License

MIT. See [LICENSE](LICENSE).
