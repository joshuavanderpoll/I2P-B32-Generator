# I2P Vanity Address Generator

![Demo](assets/demo.gif)

## Description
A small Rust tool that generates `.b32.i2p` addresses starting with a prefix you choose. It writes a private key file that works with both i2pd and Java I2P.

How it works: a `.b32.i2p` address is the base32 SHA-256 hash of the destination. Each worker generates real keys (Ed25519 signing key, ElGamal encryption key) and then only changes the 96 random padding bytes in the destination. A hit costs one SHA-256 call instead of a new key pair, so it is very fast (around 68 million addresses per second on an 8 core M-series Mac). After every hit the worker generates new keys, so no two addresses share a key.

## Download
Prebuilt binaries for Linux, macOS and Windows (x64 and ARM64) are on the [Releases](https://github.com/joshuavanderpoll/I2P-B32-Generator/releases) page.

Every release includes a `SHA256SUMS` file and a signed build provenance attestation. To check a download:
```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify i2p-vanity-generator-*.tar.gz --repo joshuavanderpoll/I2P-B32-Generator
```

On macOS, remove the quarantine flag after downloading:
```bash
xattr -d com.apple.quarantine i2p-vanity-generator
```

## Building from source
Requires [Rust](https://rustup.rs).

```bash
git clone https://github.com/joshuavanderpoll/I2P-B32-Generator.git
cd I2P-B32-Generator
cargo build --release
```

## Usage
Generate addresses that start with "github" or "example":
```bash
./target/release/i2p-vanity-generator github example
```

Options:
- `-o, --output-dir <DIR>`: where found keys are saved (default `i2p_keys`)
- `-t, --threads <N>`: number of worker threads (default all CPU cores)

Press Enter to see the current status. The generator runs until you stop it with Ctrl+C.

Only `a-z` and `2-7` can appear in an address. Every extra character makes it 32 times slower:

| Prefix length | Average time at 68M/s |
|---|---|
| 6 | ~16 seconds |
| 7 | ~8 minutes |
| 8 | ~4.5 hours |
| 9 | ~6 days |

Each found address gets its own folder:
- `hostname`: the `.b32.i2p` address
- `destination.b64`: the public destination (for address books)
- `privkey.dat`: the private key file, keep this secret

## Using the key
**i2pd**, in `tunnels.conf`:
```ini
[my-site]
type = http
host = 127.0.0.1
port = 8080
keys = /path/to/privkey.dat
```

**Java I2P**: in the Hidden Services Manager, create a server tunnel and set "Private key file" to the path of `privkey.dat`.

## License
GPL-3.0, see [LICENSE](LICENSE).
