use clap::Parser;
use ed25519_dalek::SigningKey;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

// RFC 3526 group 14, the 2048-bit prime I2P uses for ElGamal
const ELGAMAL_PRIME_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

// Destination layout: 256 byte ElGamal key, 96 byte padding, 32 byte Ed25519 key, 7 byte key certificate
const DEST_LEN: usize = 391;
const PADDING_START: usize = 256;
const SIGNING_KEY_START: usize = 352;
const CERT_START: usize = 384;
// KEY certificate, payload length 4, signing type 7 (Ed25519), crypto type 0 (ElGamal)
const KEY_CERT: [u8; 7] = [5, 0, 4, 0, 7, 0, 0];

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const I2P_BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
const STATS_BATCH: u64 = 4096;

#[derive(Parser)]
#[command(about = "Generate I2P .b32.i2p vanity addresses")]
struct Args {
    /// Prefixes the address should start with
    #[arg(required = true)]
    prefixes: Vec<String>,

    /// Directory to save found keys into
    #[arg(short, long, default_value = "i2p_keys")]
    output_dir: PathBuf,

    /// Number of worker threads (default: all CPU cores)
    #[arg(short, long)]
    threads: Option<usize>,
}

struct Prefix {
    text: String,
    bits: Vec<u8>,
    mask: Vec<u8>,
}

impl Prefix {
    fn parse(raw: &str) -> Result<Self, String> {
        let lowered = raw.trim().to_lowercase();
        let text = lowered.trim_end_matches(".b32.i2p").to_string();

        if text.is_empty() || text.len() > 51 {
            return Err(format!("prefix \"{raw}\" must be 1 to 51 characters"));
        }

        let byte_len = (text.len() * 5).div_ceil(8);
        let mut bits = vec![0u8; byte_len];
        let mut mask = vec![0u8; byte_len];

        for (i, c) in text.bytes().enumerate() {
            let value = BASE32.iter().position(|&a| a == c).ok_or_else(|| {
                format!(
                    "prefix \"{raw}\" contains \"{}\", only a-z and 2-7 are possible",
                    c as char
                )
            })?;

            for b in 0..5 {
                let bit = i * 5 + b;
                let set = ((value >> (4 - b)) & 1) as u8;
                bits[bit / 8] |= set << (7 - bit % 8);
                mask[bit / 8] |= 1 << (7 - bit % 8);
            }
        }

        Ok(Self { text, bits, mask })
    }

    fn matches(&self, hash: &[u8]) -> bool {
        self.bits
            .iter()
            .zip(&self.mask)
            .zip(hash)
            .all(|((bits, mask), byte)| byte & mask == *bits)
    }
}

struct Keys {
    destination: [u8; DEST_LEN],
    elgamal_private: [u8; 256],
    signing_seed: [u8; 32],
}

impl Keys {
    fn generate(prime: &BigUint) -> Self {
        let mut elgamal_private = random::<256>();
        // keeps the exponent below the prime
        elgamal_private[0] &= 0x7f;
        let elgamal_public = BigUint::from(2u32)
            .modpow(&BigUint::from_bytes_be(&elgamal_private), prime)
            .to_bytes_be();

        let signing_seed = random::<32>();
        let signing_public = SigningKey::from_bytes(&signing_seed).verifying_key();

        let mut destination = [0u8; DEST_LEN];
        destination[PADDING_START - elgamal_public.len()..PADDING_START]
            .copy_from_slice(&elgamal_public);
        destination[PADDING_START..SIGNING_KEY_START].copy_from_slice(&random::<96>());
        destination[SIGNING_KEY_START..CERT_START].copy_from_slice(signing_public.as_bytes());
        destination[CERT_START..].copy_from_slice(&KEY_CERT);

        Self {
            destination,
            elgamal_private,
            signing_seed,
        }
    }

    // Same layout as i2pd and Java I2P private key files: destination, encryption key, signing key
    fn private_key_file(&self) -> Vec<u8> {
        [
            &self.destination[..],
            &self.elgamal_private,
            &self.signing_seed,
        ]
        .concat()
    }
}

struct Stats {
    generated: AtomicU64,
    found: AtomicU64,
    started: Instant,
}

impl Stats {
    fn print(&self) {
        let generated = self.generated.load(Ordering::Relaxed);
        let rate = generated as f64 / self.started.elapsed().as_secs_f64().max(1.0);
        println!(
            "[@] {}s: Generated {} addresses ({:.0}/s), Found {} addresses",
            self.started.elapsed().as_secs(),
            generated,
            rate,
            self.found.load(Ordering::Relaxed)
        );
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("system random number generator failed");
    bytes
}

fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut buffer: u32 = 0;
    let mut pending = 0;

    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        pending += 8;
        while pending >= 5 {
            pending -= 5;
            out.push(BASE32[((buffer >> pending) & 31) as usize] as char);
        }
    }

    if pending > 0 {
        out.push(BASE32[((buffer << (5 - pending)) & 31) as usize] as char);
    }

    out
}

fn i2p_base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;

        for i in 0..4 {
            if i <= chunk.len() {
                out.push(I2P_BASE64[((n >> (18 - i * 6)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }

    out
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(data)
}

fn save_result(keys: &Keys, hostname: &str, output_dir: &Path) -> io::Result<PathBuf> {
    let dir = output_dir.join(hostname.trim_end_matches(".b32.i2p"));
    create_private_dir(&dir)?;
    fs::write(dir.join("hostname"), format!("{hostname}\n"))?;
    fs::write(
        dir.join("destination.b64"),
        format!("{}\n", i2p_base64(&keys.destination)),
    )?;
    write_private_file(&dir.join("privkey.dat"), &keys.private_key_file())?;
    Ok(dir)
}

fn worker(prefixes: &[Prefix], output_dir: &Path, prime: &BigUint, stats: &Stats) {
    loop {
        let mut keys = Keys::generate(prime);

        // The first 256 bytes are exactly four SHA-256 blocks, so hash them once and only vary the padding
        let mut base = Sha256::new();
        base.update(&keys.destination[..PADDING_START]);

        let mut counter: u64 = 0;
        loop {
            keys.destination[PADDING_START..PADDING_START + 8]
                .copy_from_slice(&counter.to_le_bytes());
            let hash = base
                .clone()
                .chain_update(&keys.destination[PADDING_START..])
                .finalize();
            counter += 1;

            if counter.is_multiple_of(STATS_BATCH) {
                stats.generated.fetch_add(STATS_BATCH, Ordering::Relaxed);
            }

            let Some(prefix) = prefixes.iter().find(|p| p.matches(&hash)) else {
                continue;
            };

            stats
                .generated
                .fetch_add(counter % STATS_BATCH, Ordering::Relaxed);
            stats.found.fetch_add(1, Ordering::Relaxed);

            let hostname = format!("{}.b32.i2p", base32(&hash));
            match save_result(&keys, &hostname, output_dir) {
                Ok(dir) => println!(
                    "[√] Address generated successfully! (prefix \"{}\")\nHostname:  {}\nSaved to:  {}\n",
                    prefix.text,
                    hostname,
                    dir.display()
                ),
                Err(e) => eprintln!("[!] Found {hostname} but could not save it: {e}"),
            }

            // Fresh keys after every hit so no two saved addresses share a signing key
            break;
        }
    }
}

fn main() {
    let args = Args::parse();

    let prefixes: Vec<Prefix> = args
        .prefixes
        .iter()
        .map(|p| Prefix::parse(p))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| {
            eprintln!("[!] Error: {e}");
            process::exit(1);
        });

    if let Err(e) = create_private_dir(&args.output_dir) {
        eprintln!(
            "[!] Error: could not create {}: {e}",
            args.output_dir.display()
        );
        process::exit(1);
    }

    let threads = args
        .threads
        .unwrap_or_else(|| thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);

    let prime =
        Arc::new(BigUint::parse_bytes(ELGAMAL_PRIME_HEX.as_bytes(), 16).expect("valid prime"));
    let prefixes = Arc::new(prefixes);
    let output_dir = Arc::new(args.output_dir);
    let stats = Arc::new(Stats {
        generated: AtomicU64::new(0),
        found: AtomicU64::new(0),
        started: Instant::now(),
    });

    {
        let stats = Arc::clone(&stats);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(30));
                stats.print();
            }
        });
    }

    {
        let stats = Arc::clone(&stats);
        thread::spawn(move || {
            for _ in io::stdin().lock().lines() {
                stats.print();
            }
        });
    }

    println!("[i] Press Enter to see the current status");
    println!("[@] Generating addresses with {threads} threads...\n");

    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let prefixes = Arc::clone(&prefixes);
            let output_dir = Arc::clone(&output_dir);
            let prime = Arc::clone(&prime);
            let stats = Arc::clone(&stats);
            thread::spawn(move || worker(&prefixes, &output_dir, &prime, &stats))
        })
        .collect();

    for handle in workers {
        let _ = handle.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prime() -> BigUint {
        BigUint::parse_bytes(ELGAMAL_PRIME_HEX.as_bytes(), 16).unwrap()
    }

    #[test]
    fn base32_matches_rfc_4648() {
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32(&[0u8; 32]).len(), 52);
    }

    #[test]
    fn i2p_base64_uses_i2p_alphabet() {
        assert_eq!(i2p_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(i2p_base64(&[0xfb, 0xff]), "-~8=");
    }

    #[test]
    fn prefix_parsing() {
        assert_eq!(Prefix::parse(" Test.b32.i2p ").unwrap().text, "test");
        assert!(Prefix::parse("h4ck1ndex").is_err());
        assert!(Prefix::parse("").is_err());
        assert!(Prefix::parse(&"a".repeat(52)).is_err());
    }

    #[test]
    fn prefix_matching_agrees_with_base32() {
        let prefixes: Vec<Prefix> = ["a", "q7", "abc"]
            .iter()
            .map(|p| Prefix::parse(p).unwrap())
            .collect();

        for _ in 0..20_000 {
            let hash = random::<32>();
            let address = base32(&hash);
            for prefix in &prefixes {
                assert_eq!(prefix.matches(&hash), address.starts_with(&prefix.text));
            }
        }
    }

    #[test]
    fn destination_layout() {
        let prime = prime();
        let keys = Keys::generate(&prime);

        let elgamal_public =
            BigUint::from(2u32).modpow(&BigUint::from_bytes_be(&keys.elgamal_private), &prime);
        assert_eq!(
            BigUint::from_bytes_be(&keys.destination[..PADDING_START]),
            elgamal_public
        );

        let signing_public = SigningKey::from_bytes(&keys.signing_seed).verifying_key();
        assert_eq!(
            &keys.destination[SIGNING_KEY_START..CERT_START],
            signing_public.as_bytes()
        );
        assert_eq!(keys.destination[CERT_START..], KEY_CERT);

        let file = keys.private_key_file();
        assert_eq!(file.len(), DEST_LEN + 256 + 32);
        assert_eq!(file[..DEST_LEN], keys.destination);
    }

    #[cfg(unix)]
    #[test]
    fn saved_keys_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let output_dir = std::env::temp_dir().join(format!("i2p-test-{}", base32(&random::<8>())));
        let keys = Keys::generate(&prime());
        let hostname = format!("{}.b32.i2p", base32(&Sha256::digest(keys.destination)));
        let dir = save_result(&keys, &hostname, &output_dir).unwrap();

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("privkey.dat")), 0o600);
        assert_eq!(
            fs::read(dir.join("privkey.dat")).unwrap(),
            keys.private_key_file()
        );

        fs::remove_dir_all(output_dir).unwrap();
    }
}
