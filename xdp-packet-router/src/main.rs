use std::fs;

use anyhow::{Context as _, bail};
use aya::programs::{Xdp, XdpMode};
use aya::maps::DevMapHash;
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use tokio::signal;

use xdp_packet_router_common::{MAX_PROPOSERS};

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: String,

    /// Пример: --route 0=eth1 --route 5=veth-custom
    #[clap(short, long, required = true)]
    route: Vec<String>
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdp-packet-router"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let Opt { iface, route } = opt;
    let program: &mut Xdp = ebpf.program_mut("xdp_packet_router").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    let mut routes = DevMapHash::try_from(ebpf.map_mut("ROUTES").unwrap())
        .context("Failed to get eBPF map 'ROUTES'")?;

    if !route.is_empty() {
        println!("Applying custom CLI route...");
        for route_str in &route {
            let (proposer_str, iface_name) = route_str
                .split_once('=')
                .context("Route must be formatted as PROPOSER_INDEX=INTERFACE (e.g. 0=eth1)")?;
            
            let proposer_id: u32 = proposer_str
                .parse()
                .context("Invalid proposer index, must be a number")?;
            
            if proposer_id >= MAX_PROPOSERS {
                bail!("Proposer index {} exceeds maximum allowed {}", proposer_id, MAX_PROPOSERS);
            }
            
            let clean_iface = iface_name.trim();
            let sys_path = format!("/sys/class/net/{}/ifindex", clean_iface);
            let ifindex: u32 = fs::read_to_string(&sys_path)
                .with_context(|| format!("Failed to read ifindex for custom interface '{}'", clean_iface))?
                .trim()
                .parse()
                .with_context(|| format!("Failed to parse ifindex for custom interface '{}'", clean_iface))?;

            routes.insert(proposer_id, ifindex, None, 0)
                .with_context(|| format!("Failed to insert custom route for proposer {}", proposer_id))?;
                
            println!("  [Override] Proposer {} -> {} (ifindex: {})", proposer_id, clean_iface, ifindex);
        }
    }

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    println!("Exiting...");

    Ok(())
}
