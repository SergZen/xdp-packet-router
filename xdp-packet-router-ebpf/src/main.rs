#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action, macros::{map, xdp}, maps::{DevMapHash}, programs::XdpContext};
use aya_log_ebpf::info;

use core::mem;

use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpError, IpProto, Ipv4Hdr},
    udp::UdpHdr,
};

use xdp_packet_router_common::{MAX_PROPOSERS, PSHRED_PORT};

#[repr(C, packed)]
struct PshredHdr {
    pub epoch: u64,
    pub cycle: u64,
    pub proposer_index: u32,
    pub pslice_index: u64,
    pub shred_index: u32,
    pub commitment: [u8; 32],
    pub merkle_root: [u8; 32],
    pub signature: [u8; 64],
}

#[map(name = "ROUTES")]
static ROUTES: DevMapHash = DevMapHash::with_max_entries(MAX_PROPOSERS, 0);

#[xdp]
pub fn xdp_packet_router(ctx: XdpContext) -> u32 {
    match try_xdp_packet_router(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

fn try_xdp_packet_router(ctx: XdpContext) -> Result<u32, ()> {
    let eth_hdr: *const EthHdr = ptr_at(&ctx, 0)?;
    match unsafe { (*eth_hdr).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let ipv4_hdr: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
    let ihl = unsafe { (*ipv4_hdr).ihl() as usize * 4 };
    if ihl < Ipv4Hdr::LEN {
        return Ok(xdp_action::XDP_PASS);
    }

    let proto = unsafe { (*ipv4_hdr).proto() }
        .map_err(|IpError::InvalidProto(_proto)| ())?;

    if proto != IpProto::Udp {
        return Ok(xdp_action::XDP_PASS);
    }

    let udp_hdr: *const UdpHdr = ptr_at(&ctx, EthHdr::LEN + ihl)?;
    let dst_port = unsafe { (*udp_hdr).dst_port() };
    if dst_port != PSHRED_PORT {
        return Ok(xdp_action::XDP_PASS);
    }

    let pshred_hdr: *const PshredHdr = ptr_at(&ctx, EthHdr::LEN + ihl + UdpHdr::LEN)?;

    let proposer_index = u32::from_be(unsafe { (*pshred_hdr).proposer_index });

    if proposer_index < MAX_PROPOSERS {
        info!(ctx, "redirect: proposer_index={}", proposer_index);
        return Ok(ROUTES
            .redirect(proposer_index, 0)
            .unwrap_or(xdp_action::XDP_PASS));
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
