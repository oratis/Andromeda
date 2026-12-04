use std::env;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 || args[0] != "footprint-sample" {
        return Err("usage: andromeda-testtools footprint-sample CGROUP CONTAINER_PASSWD".into());
    }
    let sample = andromeda_env::footprint::sample(
        Path::new(&args[1]),
        Path::new("/proc"),
        Path::new(&args[2]),
    )?;
    println!("{}", serde_json::to_string(&sample)?);
    Ok(())
}
