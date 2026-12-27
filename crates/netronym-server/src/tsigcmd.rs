//! `netronymd tsig generate NAME [ALGORITHM]`: prints a new random TSIG key as a TOML snippet
//! (32, 48 or 64 random octets depending on the hash).

use netronym_proto::Name;
use netronym_proto::tsig::{TsigAlgorithm, TsigKey};

pub const USAGE: &str = "TSIG commands:
  netronymd tsig generate NAME [ALGORITHM]   (default algorithm: hmac-sha256)";

/// Secret length generated for `alg`.
fn secret_len(alg: TsigAlgorithm) -> usize {
    match alg {
        TsigAlgorithm::HmacSha384 | TsigAlgorithm::HmacSha384_192 => 48,
        TsigAlgorithm::HmacSha512 | TsigAlgorithm::HmacSha512_256 => 64,
        _ => 32,
    }
}

pub fn generate(name: &Name, alg: TsigAlgorithm) -> Result<TsigKey, String> {
    let mut secret = vec![0u8; secret_len(alg)];
    getrandom::fill(&mut secret).map_err(|e| format!("no random source: {e}"))?;
    Ok(TsigKey::new(name.clone(), alg, secret))
}

/// Runs a `tsig` subcommand; `args` are the words after `tsig`.
pub fn run(args: &[String], out: &mut dyn std::io::Write) -> Result<(), String> {
    let (Some("generate"), Some(name)) = (args.first().map(String::as_str), args.get(1)) else {
        return Err(USAGE.into());
    };
    if args.len() > 3 {
        return Err(USAGE.into());
    }
    let name = Name::from_api_str(name.trim_end_matches('.'))
        .map_err(|_| format!("invalid key name {name:?}"))?;
    let alg = match args.get(2) {
        Some(a) => {
            TsigAlgorithm::from_name(a).ok_or_else(|| format!("unsupported algorithm {a:?}"))?
        }
        None => TsigAlgorithm::HmacSha256,
    };
    let key = generate(&name, alg)?;
    let shown = name.to_string();
    writeln!(
        out,
        "[[tsig_key]]\nname = \"{}\"\nalgorithm = \"{}\"\nsecret = \"{}\"",
        shown.trim_end_matches('.'),
        alg,
        key.secret_base64()
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn generated_snippet_is_valid_config() {
        let mut out = Vec::new();
        run(
            &[
                "generate".into(),
                "xfr.example".into(),
                "hmac-sha512".into(),
            ],
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let keys = Config::from_toml(&text, std::path::Path::new("x.toml"))
            .unwrap()
            .tsig_keys()
            .unwrap();
        let k = keys.get(&Name::parse("xfr.example.").unwrap()).unwrap();
        assert_eq!(k.algorithm, TsigAlgorithm::HmacSha512);
        assert_eq!(k.secret().len(), 64);
        let a = generate(&Name::root(), TsigAlgorithm::HmacSha256).unwrap();
        let b = generate(&Name::root(), TsigAlgorithm::HmacSha256).unwrap();
        assert_ne!(a.secret(), b.secret());
        assert!(run(&["generate".into()], &mut Vec::new()).is_err());
        assert!(
            run(
                &["generate".into(), "k".into(), "md4".into()],
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
