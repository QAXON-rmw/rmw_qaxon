//! Provision a validated production QKD/SAE profile directory.
//!
//! Usage:
//!   qaxon_qkd_provision --output-dir DIR --kme-url URL --sae-id ID \
//!       --ca-cert CA.pem --client-cert SAE.crt --client-key SAE.key

fn usage() -> String {
    "usage: qaxon_qkd_provision --output-dir DIR --kme-url URL --sae-id ID --ca-cert CA.pem --client-cert SAE.crt --client-key SAE.key".to_string()
}

fn main() {
    if let Err(error) = run() {
        eprintln!("qaxon_qkd_provision: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut output_dir = None;
    let mut kme_url = None;
    let mut sae_id = None;
    let mut ca_cert = None;
    let mut client_cert = None;
    let mut client_key = None;
    let mut index = 0usize;
    while index < args.len() {
        let flag = args[index].as_str();
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{}", usage()))?
            .clone();
        match flag {
            "--output-dir" => output_dir = Some(value),
            "--kme-url" => kme_url = Some(value),
            "--sae-id" => sae_id = Some(value),
            "--ca-cert" => ca_cert = Some(value),
            "--client-cert" => client_cert = Some(value),
            "--client-key" => client_key = Some(value),
            "--help" | "-h" => {
                println!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
        index += 2;
    }
    qaxon_core::qkd::provision_qkd_profile(
        std::path::Path::new(
            &output_dir.ok_or_else(|| format!("--output-dir is required\n{}", usage()))?,
        ),
        &kme_url.ok_or_else(|| format!("--kme-url is required\n{}", usage()))?,
        &sae_id.ok_or_else(|| format!("--sae-id is required\n{}", usage()))?,
        std::path::Path::new(
            &ca_cert.ok_or_else(|| format!("--ca-cert is required\n{}", usage()))?,
        ),
        std::path::Path::new(
            &client_cert.ok_or_else(|| format!("--client-cert is required\n{}", usage()))?,
        ),
        std::path::Path::new(
            &client_key.ok_or_else(|| format!("--client-key is required\n{}", usage()))?,
        ),
    )
}
