#![no_std]
#![no_main]
use core::arch::{asm, global_asm};
use core::hint::black_box;
use sw_ntn_geo::ie::*;
use sw_ntn_geo::ta::*;
use sw_ntn_geo::ue::*;
use sw_ntn_geo::*;

global_asm!(".section .text.entry", ".globl _start", "_start:", "la sp, __stack_top", "call main", "1: wfi", "j 1b");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    puts("panic\n");
    loop {}
}

fn putc(c: u8) {
    unsafe { core::ptr::write_volatile(0x1000_0000 as *mut u8, c) }
}
fn puts(s: &str) {
    for b in s.bytes() {
        putc(b)
    }
}
fn putn(mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = 20;
    if n == 0 {
        putc(b'0');
        return;
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    for b in &buf[i..] {
        putc(*b)
    }
}
fn instret() -> u64 {
    let x: u64;
    unsafe { asm!("csrr {}, instret", out(reg) x) };
    x
}
fn cycle() -> u64 {
    let x: u64;
    unsafe { asm!("csrr {}, cycle", out(reg) x) };
    x
}

fn bench<F: FnMut() -> f64>(name: &str, mut f: F) {
    let mut sink = 0.0;
    let (i0, c0) = (instret(), cycle());
    let n = 50u64;
    for _ in 0..n {
        sink += black_box(f());
    }
    let (i1, c1) = (instret(), cycle());
    puts(name);
    puts(": instr/op = ");
    putn((i1 - i0) / n);
    puts(" cycle/op = ");
    putn((c1 - c0) / n);
    puts(" sink ");
    putn((sink.abs() * 1000.0) as u64 % 1000);
    puts("\n");
}

#[no_mangle]
pub extern "C" fn main() -> ! {
    puts("rvbench start\n");
    // inclined GEO (3 deg, e = 0.0005) as a SIB19 would describe it
    let el = Elements::with_subsatellite_longitude(GEO_SMA_M, 0.0005, 3.0, 0.0, 10.0, 0.0);
    let pv = PositionVelocity::encode(&el.state_ecef(0.0)).unwrap();
    let orb = Orbital::encode(&el).unwrap();
    let ue = Site::new(Earth::Wgs84, Geodetic::new(40.0, 0.0, 0.0));
    let gw = Site::new(Earth::Wgs84, Geodetic::new(50.0, 10.0, 0.0));
    let terms = CommonTaTerms::from_geometry(el.state_ecef(0.0), el.accel_ecef(0.0), gw.ecef);
    let info = TaInfo::encode(&terms).unwrap();
    let sat_o = ServingSatellite::from_sib19(0.0, &EphemerisInfo::Orbital(orb), info);
    let sat_p = ServingSatellite::from_sib19(0.0, &EphemerisInfo::PositionVelocity(pv), info);
    let mut t = 1000.0;
    bench("Kepler solve (e=0.0005)", || sw_ntn_geo::orbit::solve_kepler(black_box(1.234), 0.0005));
    bench("state_ecef", || el.state_ecef(black_box(5000.0)).r.x);
    bench("UE recompute (orbital format): propagate+link+Doppler+TA", || {
        t += 0.1;
        let s = sat_o.solve(t, &ue, 2.185e9, 1.995e9);
        s.service_rtt_s + s.doppler_dl_hz + s.common_rtt_s
    });
    bench("UE recompute (state-vector format)", || {
        t += 0.1;
        let s = sat_p.solve(t, &ue, 2.185e9, 1.995e9);
        s.service_rtt_s + s.doppler_dl_hz
    });
    bench("SIB19 state vector -> elements (once per SIB19)", || {
        EphemerisInfo::PositionVelocity(black_box(pv)).elements().a
    });
    bench("Site::new (WGS-84, once at GNSS fix)", || Site::new(Earth::Wgs84, Geodetic::new(black_box(40.0), 0.0, 0.0)).ecef.x);
    puts("done\n");
    // QEMU virt test finisher
    unsafe { core::ptr::write_volatile(0x10_0000 as *mut u32, 0x5555) };
    loop {}
}
