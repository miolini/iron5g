//! Core memory map, bus traits, display modes, and Vulkan-over-PCIe ABI for the simulator.

extern crate self as sw_core; // lets #[derive(Snap)] name `::sw_core` inside this crate
pub mod snap;
pub mod topology;
pub use topology::{NodeKind, PortKind, SimGraph, SimLink, SimNode, SimPort};

pub mod mmap {
    pub const BOOTROM_BASE: u64 = 0x0000_0000;
    pub const BOOTROM_SIZE: u64 = 0x0001_0000; // 64 KiB

    pub const CLINT_BASE: u64 = 0x0200_0000;
    pub const CLINT_SIZE: u64 = 0x0001_0000;

    pub const PLIC_BASE: u64 = 0x0C00_0000;
    pub const PLIC_SIZE: u64 = 0x0040_0000;

    pub const UART_BASE: u64 = 0x1000_0000;
    pub const UART_SIZE: u64 = 0x0000_1000;

    /// Second 16550: the host log channel (TX only for the host; the guest's
    /// `sw-logd` writes dmesg / syslog / service logs, docs/logs.md section 2.2).
    pub const UART_LOG_BASE: u64 = 0x1000_c000;
    pub const UART_LOG_SIZE: u64 = 0x0000_1000;

    pub const INPUT_BASE: u64 = 0x1000_4000;
    pub const INPUT_SIZE: u64 = 0x0000_1000;

    pub const PMIC_BASE: u64 = 0x1000_5000;
    pub const PMIC_SIZE: u64 = 0x0000_1000;

    /// USB 2.0 CCID eSIM (eUICC) Adapter MMIO Bridge
    pub const USB_ESIM_BASE: u64 = 0x1000_6000;
    pub const USB_ESIM_SIZE: u64 = 0x0000_1000;

    pub const SYSCON_BASE: u64 = 0x0010_0000; // sifive,test poweroff/reboot
    pub const SYSCON_SIZE: u64 = 0x0000_1000;

    /// PCIe ECAM configuration space (16 MiB)
    pub const PCIE_ECAM_BASE: u64 = 0x3000_0000;
    pub const PCIE_ECAM_SIZE: u64 = 0x0100_0000;

    /// PCIe MMIO 32-bit BAR window (matches SW1 0x4000_0000..0x7FFF_FFFF)
    pub const PCIE_MMIO_BASE: u64 = 0x4000_0000;
    pub const PCIE_MMIO_SIZE: u64 = 0x2000_0000; // 512 MiB

    /// GPU BAR0 MMIO Registers (1 MiB) — PF0
    pub const GPU_BAR0_BASE: u64 = 0x4000_0000;
    pub const GPU_BAR0_SIZE: u64 = 0x0010_0000;

    /// GPU SR-IOV VF0 BAR0 MMIO Registers (1 MiB) — Passthrough to Guest VM 1
    pub const GPU_VF0_BAR0_BASE: u64 = 0x5000_0000;
    pub const GPU_VF0_BAR0_SIZE: u64 = 0x0010_0000;

    /// P4 Ethernet Switch Processor BAR0 Control Plane (1 MiB) — Confidential VM 0 only
    pub const P4_BAR0_BASE: u64 = 0x5020_0000;
    pub const P4_BAR0_SIZE: u64 = 0x0010_0000;

    /// P4 Ethernet Switch SR-IOV VF0 Data Plane NIC (1 MiB) — Passthrough to Guest VM 1
    pub const P4_VF0_BAR0_BASE: u64 = 0x5030_0000;
    pub const P4_VF0_BAR0_SIZE: u64 = 0x0010_0000;

    /// NVMe 1.4 PCIe Controller BAR0 Registers & Doorbells (64 KiB) — 32 GiB Raw Block Storage
    pub const NVME_BAR0_BASE: u64 = 0x5040_0000;
    pub const NVME_BAR0_SIZE: u64 = 0x0001_0000;

    /// P4 Ethernet Switch SR-IOV VF1 Data/eCPRI Plane NIC (1 MiB) — Passthrough to 5G Modem VM 2
    pub const P4_VF1_BAR0_BASE: u64 = 0x5050_0000;
    pub const P4_VF1_BAR0_SIZE: u64 = 0x0010_0000;

    /// GPU BAR2 VRAM / Scanout / Command Ring Aperture (64 MiB)
    pub const GPU_BAR2_BASE: u64 = 0x4800_0000;
    pub const GPU_BAR2_SIZE: u64 = 0x0400_0000;

    /// Confidential Computing Protected Enclave Memory (16 MiB reserved for VM 0 TSM)
    pub const CONF_RAM_BASE: u64 = 0x2000_0000;
    pub const CONF_RAM_SIZE: u64 = 0x0100_0000; // 16 MiB confidential enclave/VM0 region

    /// 5G Modem VM (VM 2) Isolated Baseband Memory (16 MiB)
    pub const MODEM_RAM_BASE: u64 = 0x2100_0000;
    pub const MODEM_RAM_SIZE: u64 = 0x0100_0000;

    /// Main DRAM (4 GiB)
    pub const DRAM_BASE: u64 = 0x8000_0000;
    pub const DRAM_DEFAULT_SIZE: usize = 4 * 1024 * 1024 * 1024;

    /// PLIC IRQ numbers
    pub const IRQ_UART: u32 = 10;
    pub const IRQ_GPU_PCI: u32 = 11;
    pub const IRQ_INPUT_HID: u32 = 12;
    pub const IRQ_PMIC: u32 = 13;
    pub const IRQ_P4_PCI: u32 = 14;
    pub const IRQ_USB_ESIM: u32 = 15;
    pub const IRQ_UART_LOG: u32 = 20;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub name: &'static str,
}

impl DisplayMode {
    pub const RES_480X272: Self = Self {
        width: 480,
        height: 272,
        refresh_hz: 60,
        name: "480x272 (qHD Handheld)",
    };
    pub const RES_800X480: Self = Self {
        width: 800,
        height: 480,
        refresh_hz: 60,
        name: "800x480 (WVGA)",
    };
    pub const RES_1280X720: Self = Self {
        width: 1280,
        height: 720,
        refresh_hz: 60,
        name: "1280x720 (HD 720p)",
    };
    pub const RES_1920X1080: Self = Self {
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        name: "1920x1080 (FHD 1080p)",
    };

    pub const PRESETS: &'static [Self] = &[
        Self::RES_480X272,
        Self::RES_800X480,
        Self::RES_1280X720,
        Self::RES_1920X1080,
    ];
}

impl Default for DisplayMode {
    /// Default user display: 1920x1080 @ 60 Hz (the guest's Wayland desktop).
    fn default() -> Self {
        Self::RES_1920X1080
    }
}

/// Shared ABI between Linux `swgpu_drm` / `swgpu_icd` and Rust `sw-gpu` PCIe card.
pub mod gpu_abi {
    pub const PCI_VENDOR_ID: u16 = 0x5357;
    pub const PCI_DEVICE_ID: u16 = 0x0001; // SWGPU-VK1 Virtual Vulkan GPU
    pub const PCI_CLASS_DISPLAY_3D: u32 = 0x030200; // 3D controller

    pub const GPU_MAGIC: u32 = 0x5357_564B; // "SWVK"
    pub const GPU_VERSION: u32 = 0x0001_0000;

    // BAR0 MMIO Register Offsets
    pub const REG_MAGIC: u64 = 0x0000;
    pub const REG_VERSION: u64 = 0x0004;
    pub const REG_STATUS: u64 = 0x0008; // bit 0: busy, bit 1: vblank, bit 2: hdmi_hpd
    pub const REG_IRQ_STATUS: u64 = 0x000C; // bit 0: fence_done, bit 1: vblank
    pub const REG_IRQ_MASK: u64 = 0x0010;
    pub const REG_CMD_RING_PA_LO: u64 = 0x0014;
    pub const REG_CMD_RING_PA_HI: u64 = 0x0018;
    pub const REG_CMD_RING_CAP: u64 = 0x001C; // capacity in u32 words
    pub const REG_CMD_HEAD: u64 = 0x0020; // consumer index (GPU)
    pub const REG_CMD_TAIL: u64 = 0x0024; // producer index (CPU/Linux)
    pub const REG_DOORBELL: u64 = 0x0028; // write triggers immediate ring drain
    pub const REG_FENCE_COMPLETED: u64 = 0x002C;

    // HDMI / CRTC registers
    pub const REG_DISP_WIDTH: u64 = 0x0040;
    pub const REG_DISP_HEIGHT: u64 = 0x0044;
    pub const REG_DISP_STRIDE: u64 = 0x0048;
    pub const REG_DISP_FB_OFFSET: u64 = 0x004C; // offset in BAR2 VRAM
    pub const REG_DISP_ENABLE: u64 = 0x0050;
    pub const REG_HDMI_HPD: u64 = 0x0054;
    pub const REG_HDMI_VBLANK_CNT: u64 = 0x0058;
    pub const REG_HDMI_PIXEL_CLK_KHZ: u64 = 0x005C;
    pub const REG_DRAW_CALLS: u64 = 0x0060;
    pub const REG_TRIANGLES_DRAWN: u64 = 0x0064;
    pub const REG_PRESENT_CNT: u64 = 0x0068;

    /// EDID 128-byte block mapped at 0x0100..0x017F
    pub const REG_EDID_BASE: u64 = 0x0100;

    // Vulkan-style Command Packet Opcodes (header word: [31:16] word_count, [15:0] opcode)
    pub const CMD_NOP: u16 = 0x0000;
    pub const CMD_BEGIN_RENDER_PASS: u16 = 0x0001; // words: fb_offset, width, height, clear_rgba, clear_depth_u32
    pub const CMD_END_RENDER_PASS: u16 = 0x0002;
    pub const CMD_BIND_PIPELINE: u16 = 0x0003; // words: shader_id, flags (bit0: depth_test, bit1: cull_back, bit2: wireframe)
    pub const CMD_SET_VIEWPORT: u16 = 0x0004; // words: x_f32, y_f32, w_f32, h_f32, min_d_f32, max_d_f32
    pub const CMD_SET_SCISSOR: u16 = 0x0005; // words: x, y, w, h
    pub const CMD_PUSH_MVP: u16 = 0x0006; // 16 f32 words (column-major 4x4 MVP) + 4 f32 params (time, pad)
    pub const CMD_BIND_VERTEX_BUF: u16 = 0x0007; // words: pa_lo, pa_hi, stride_bytes, vertex_count
    pub const CMD_DRAW: u16 = 0x0008; // words: vertex_count, first_vertex
    pub const CMD_PRESENT: u16 = 0x0009; // words: fb_offset, width, height, fence_id
    pub const CMD_BLIT_VRAM: u16 = 0x000A; // words: src_offset, dst_offset, width, height
}

/// Gamepad / Handheld physical controls state shared between Bevy 3D UI, `sw-input`, and guest.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GamepadState {
    pub up: bool,
    pub down: bool,
    pub left: bool,
    pub right: bool,
    pub a: bool,
    pub b: bool,
    pub x: bool,
    pub y: bool,
    pub l1: bool,
    pub r1: bool,
    pub l2: bool,
    pub r2: bool,
    pub start: bool,
    pub select: bool,
    pub stick_lx: f32, // -1.0 .. 1.0
    pub stick_ly: f32, // -1.0 .. 1.0
    pub stick_rx: f32, // -1.0 .. 1.0
    pub stick_ry: f32, // -1.0 .. 1.0
}

impl GamepadState {
    pub fn buttons_bitmask(&self) -> u32 {
        let mut m = 0u32;
        if self.up {
            m |= 1 << 0;
        }
        if self.down {
            m |= 1 << 1;
        }
        if self.left {
            m |= 1 << 2;
        }
        if self.right {
            m |= 1 << 3;
        }
        if self.a {
            m |= 1 << 4;
        }
        if self.b {
            m |= 1 << 5;
        }
        if self.x {
            m |= 1 << 6;
        }
        if self.y {
            m |= 1 << 7;
        }
        if self.l1 {
            m |= 1 << 8;
        }
        if self.r1 {
            m |= 1 << 9;
        }
        if self.l2 {
            m |= 1 << 10;
        }
        if self.r2 {
            m |= 1 << 11;
        }
        if self.start {
            m |= 1 << 12;
        }
        if self.select {
            m |= 1 << 13;
        }
        m
    }
}

/// Simple synchronous MMIO device trait.
pub trait MmioDevice: Send {
    fn read(&mut self, offset: u64, size: usize) -> u64;
    fn write(&mut self, offset: u64, size: usize, val: u64);
}
