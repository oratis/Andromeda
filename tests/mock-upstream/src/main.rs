//! `andromeda-mock-upstream`: serve the scripted providers over TLS and the
//! control interface over plain HTTP (T17 §4.3).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use andromeda_mock_upstream::{HOSTS, Mock, control, scenario, serve, tls, upstream};
use clap::Parser;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(about = "Scripted model providers for Andromeda acceptance tests")]
struct Args {
    /// Directory of scenario files.
    #[arg(long, default_value = "tests/mock-upstream/scenarios")]
    scenarios: PathBuf,
    /// `expected-keys.toml`: host name → the credential the gateway must
    /// inject (a key, `{ header, value }`, or `{ none = true }`).
    #[arg(long)]
    expected_keys: PathBuf,
    /// Where the providers are served (TLS unless --plain).
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,
    /// Where the control interface is served (plain HTTP, no
    /// authentication): an address the system under test cannot reach.
    #[arg(long, default_value = "127.0.0.1:9099")]
    control: SocketAddr,
    /// Write the test CA certificate here (PEM).
    #[arg(long)]
    ca_out: Option<PathBuf>,
    /// Serve the providers over plain HTTP: local debugging, or the
    /// `http://` base URL of a `network = "local"` provider.
    #[arg(long)]
    plain: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let run = async {
        let scenarios = scenario::load_dir(&args.scenarios)?;
        let keys_text = std::fs::read_to_string(&args.expected_keys)
            .map_err(|e| format!("{}: {e}", args.expected_keys.display()))?;
        let mock = Mock::new(scenarios, Mock::parse_keys(&keys_text)?);
        mock.reload_from(args.scenarios.clone());
        let providers = tokio::net::TcpListener::bind(args.listen)
            .await
            .map_err(|e| e.to_string())?;
        let controls = tokio::net::TcpListener::bind(args.control)
            .await
            .map_err(|e| e.to_string())?;
        let control_task = tokio::spawn(serve::plain(controls, control(mock.clone())));
        let app = upstream(mock);
        let served = if args.plain {
            serve::plain(providers, app).await
        } else {
            let pki = tls::generate(HOSTS)?;
            if let Some(path) = &args.ca_out {
                std::fs::write(path, &pki.ca_pem)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            match serve::tls(providers, app, TlsAcceptor::from(pki.server)).await {}
        };
        control_task.abort();
        served.map_err(|e| e.to_string())
    };
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("andromeda-mock-upstream: {message}");
            ExitCode::FAILURE
        }
    }
}
