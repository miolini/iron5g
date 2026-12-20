//! Composable Device, Network, and RF Simulation Graph (`SimGraph`).
//! Models boards, VMs, switches, radios, USB peripherals, and host computers
//! as typed nodes with explicit ports and point-to-point / RF links.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Pcie,
    Ethernet { mtu: usize },
    Ecpri { mtu: usize },
    Usb,
    Rf,
    Hdmi,
    N6Internet,
}

impl PortKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pcie => "PCIe",
            Self::Ethernet { .. } => "Eth",
            Self::Ecpri { .. } => "eCPRI-Jumbo",
            Self::Usb => "USB",
            Self::Rf => "RF-Air",
            Self::Hdmi => "HDMI",
            Self::N6Internet => "N6-IP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Board,
    VirtualMachine,
    Switch,
    Radio,
    UsbPeripheral,
    HostComputer,
}

#[derive(Debug, Clone)]
pub struct SimPort {
    pub id: String,
    pub kind: PortKind,
}

#[derive(Debug, Clone)]
pub struct SimNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub ports: Vec<SimPort>,
}

#[derive(Debug, Clone)]
pub struct SimLink {
    pub from_node: String,
    pub from_port: String,
    pub to_node: String,
    pub to_port: String,
    pub protocol: String,
    pub mtu: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct SimGraph {
    pub nodes: Vec<SimNode>,
    pub links: Vec<SimLink>,
}

impl SimGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_node(
        &mut self,
        id: &str,
        label: &str,
        kind: NodeKind,
        ports: Vec<(&str, PortKind)>,
    ) {
        self.nodes.push(SimNode {
            id: id.to_string(),
            label: label.to_string(),
            kind,
            ports: ports
                .into_iter()
                .map(|(pid, pk)| SimPort {
                    id: pid.to_string(),
                    kind: pk,
                })
                .collect(),
        });
    }

    pub fn connect(
        &mut self,
        from_node: &str,
        from_port: &str,
        to_node: &str,
        to_port: &str,
        protocol: &str,
        mtu: Option<usize>,
    ) {
        self.links.push(SimLink {
            from_node: from_node.to_string(),
            from_port: from_port.to_string(),
            to_node: to_node.to_string(),
            to_port: to_port.to_string(),
            protocol: protocol.to_string(),
            mtu,
        });
    }

    /// Build the default composable multi-device + 5G + CBRS SDR room topology.
    pub fn default_room_topology() -> Self {
        let mut g = Self::new();

        g.add_node(
            "board0_sw1",
            "Board 0: Handheld SW1 SoC (RV64GC)",
            NodeKind::Board,
            vec![
                ("pcie0", PortKind::Pcie),
                ("pcie1", PortKind::Pcie),
                ("pcie2", PortKind::Pcie),
                ("usb1", PortKind::Usb),
                ("eth0", PortKind::Ethernet { mtu: 1500 }),
            ],
        );
        g.add_node(
            "sw_gpu",
            "sw-gpu (Vulkan-over-PCIe)",
            NodeKind::Board,
            vec![("pcie_ep", PortKind::Pcie), ("hdmi0", PortKind::Hdmi)],
        );
        g.add_node(
            "lcd0",
            "Display (1920x1080@60)",
            NodeKind::Board,
            vec![("hdmi_in", PortKind::Hdmi)],
        );
        g.add_node(
            "nvme0",
            "NVMe 32GB Rootfs",
            NodeKind::Board,
            vec![("pcie_ep", PortKind::Pcie)],
        );
        g.add_node(
            "sw_p4",
            "sw-p4 Programmable Switch",
            NodeKind::Switch,
            vec![
                ("pcie_pf", PortKind::Pcie),
                ("port0_uplink", PortKind::Ethernet { mtu: 1500 }),
                ("port1_vm0", PortKind::Ethernet { mtu: 1500 }),
                ("port2_vm1", PortKind::Ethernet { mtu: 1500 }),
                ("port3_ecpri", PortKind::Ecpri { mtu: 9000 }),
                ("port4_vm2", PortKind::Ecpri { mtu: 9000 }),
            ],
        );
        g.add_node(
            "vm1_guest",
            "VM1: Guest VFIO (VMID=1)",
            NodeKind::VirtualMachine,
            vec![("eth0", PortKind::Ethernet { mtu: 1500 })],
        );
        g.add_node(
            "vm2_modem",
            "VM2: 5G Modem RV64 (VMID=2)",
            NodeKind::VirtualMachine,
            vec![
                ("vf1_ecpri", PortKind::Ecpri { mtu: 9000 }),
                ("usb_esim", PortKind::Usb),
            ],
        );
        g.add_node(
            "usb_esim",
            "USB eSIM CCID Adapter",
            NodeKind::UsbPeripheral,
            vec![("usb0", PortKind::Usb)],
        );
        g.add_node(
            "radio0_ecpri",
            "Handheld eCPRI Radio 0",
            NodeKind::Radio,
            vec![
                ("eth_ecpri", PortKind::Ecpri { mtu: 9000 }),
                ("ant_rf0", PortKind::Rf),
            ],
        );
        // 5G network side: two gNBs and a two-box core on two L2 switches.
        // Every gNB and core box has one NIC on each switch (docs/core-network.md).
        for (id, label) in [("gnb1", "gNB 1 (RAN)"), ("gnb2", "gNB 2 (RAN)")] {
            g.add_node(
                id,
                label,
                NodeKind::HostComputer,
                vec![
                    ("ant_rf0", PortKind::Rf),
                    ("eth_a", PortKind::Ethernet { mtu: 9000 }),
                    ("eth_b", PortKind::Ethernet { mtu: 9000 }),
                ],
            );
        }
        for (id, label) in [("sw_a", "SW-A (L2 fabric A)"), ("sw_b", "SW-B (L2 fabric B)")] {
            g.add_node(
                id,
                label,
                NodeKind::Switch,
                vec![
                    ("p0_gnb1", PortKind::Ethernet { mtu: 9000 }),
                    ("p1_gnb2", PortKind::Ethernet { mtu: 9000 }),
                    ("p2_core_a", PortKind::Ethernet { mtu: 9000 }),
                    ("p3_core_b", PortKind::Ethernet { mtu: 9000 }),
                ],
            );
        }
        g.add_node(
            "core_a",
            "Core A: AMF + SMF",
            NodeKind::HostComputer,
            vec![
                ("eth_a", PortKind::Ethernet { mtu: 9000 }),
                ("eth_b", PortKind::Ethernet { mtu: 9000 }),
            ],
        );
        g.add_node(
            "core_b",
            "Core B: UPF",
            NodeKind::HostComputer,
            vec![
                ("eth_a", PortKind::Ethernet { mtu: 9000 }),
                ("eth_b", PortKind::Ethernet { mtu: 9000 }),
                ("n6_eth", PortKind::N6Internet),
            ],
        );
        g.add_node(
            "box2_sdr_host",
            "Box 2: CBRS SDR Receiver",
            NodeKind::HostComputer,
            vec![("usb_2_1", PortKind::Usb), ("hdmi0", PortKind::Hdmi)],
        );
        g.add_node(
            "usb_sdr_dongle",
            "USB SDR Dongle (2cf0:5250)",
            NodeKind::UsbPeripheral,
            vec![("sma_ant0", PortKind::Rf), ("usb_c", PortKind::Usb)],
        );

        // Internal PCIe & Display wiring
        g.connect(
            "board0_sw1",
            "pcie0",
            "sw_gpu",
            "pcie_ep",
            "PCIe Gen4 x4",
            None,
        );
        g.connect(
            "sw_gpu",
            "hdmi0",
            "lcd0",
            "hdmi_in",
            "HDMI RGB888 1920x1080@60",
            None,
        );
        g.connect("board0_sw1", "pcie1", "nvme0", "pcie_ep", "NVMe PCIe", None);
        g.connect(
            "board0_sw1",
            "pcie2",
            "sw_p4",
            "pcie_pf",
            "PCIe SR-IOV",
            None,
        );

        // Switch & Dedicated eCPRI Jumbo Frame segment
        g.connect(
            "sw_p4",
            "port1_vm0",
            "board0_sw1",
            "eth0",
            "L2 Host eth0",
            Some(1500),
        );
        g.connect(
            "sw_p4",
            "port2_vm1",
            "vm1_guest",
            "eth0",
            "L2 VF0",
            Some(1500),
        );
        g.connect(
            "sw_p4",
            "port4_vm2",
            "vm2_modem",
            "vf1_ecpri",
            "eCPRI 0xAEFE (VF1)",
            Some(9000),
        );
        g.connect(
            "sw_p4",
            "port3_ecpri",
            "radio0_ecpri",
            "eth_ecpri",
            "Dedicated eCPRI Jumbo",
            Some(9000),
        );

        // USB Peripherals
        g.connect(
            "board0_sw1",
            "usb1",
            "usb_esim",
            "usb0",
            "USB 2.0 CCID ISO7816",
            None,
        );
        g.connect(
            "usb_sdr_dongle",
            "usb_c",
            "box2_sdr_host",
            "usb_2_1",
            "USB 3.0 Bulk IQ EP 0x81",
            None,
        );

        // Room RF Links (CBRS Band n48: 3550-3700 MHz)
        g.connect("radio0_ecpri", "ant_rf0", "gnb1", "ant_rf0", "NR CBRS n48 (3625 MHz)", None);
        g.connect("gnb1", "ant_rf0", "usb_sdr_dongle", "sma_ant0", "CBRS Air RX (3550-3700 MHz)", None);

        // Core fabric: every gNB and core box is cabled to both switches.
        for (node, port) in [("gnb1", "p0_gnb1"), ("gnb2", "p1_gnb2"), ("core_a", "p2_core_a"), ("core_b", "p3_core_b")] {
            g.connect(node, "eth_a", "sw_a", port, "L2 fabric A 198.51.100.0/24", Some(9000));
            g.connect(node, "eth_b", "sw_b", port, "L2 fabric B 203.0.113.0/24", Some(9000));
        }
        g.connect(
            "radio0_ecpri",
            "ant_rf0",
            "usb_sdr_dongle",
            "sma_ant0",
            "CBRS UL Air RX",
            None,
        );

        g
    }

    pub fn format_port_graph(&self) -> String {
        let mut out = String::new();
        for link in &self.links {
            let mtu_str = link.mtu.map(|m| format!(" [MTU {m}]")).unwrap_or_default();
            out.push_str(&format!(
                "{}:{}  ──({}{})──►  {}:{}\n",
                link.from_node, link.from_port, link.protocol, mtu_str, link.to_node, link.to_port
            ));
        }
        out
    }
}

#[cfg(test)]
mod fabric_topology_tests {
    use super::*;

    #[test]
    fn two_gnbs_and_two_core_boxes_hang_off_both_switches() {
        let g = SimGraph::default_room_topology();
        for id in ["gnb1", "gnb2", "sw_a", "sw_b", "core_a", "core_b"] {
            assert!(g.nodes.iter().any(|n| n.id == id), "{id} missing");
        }
        for sw in ["sw_a", "sw_b"] {
            for node in ["gnb1", "gnb2", "core_a", "core_b"] {
                assert!(
                    g.links.iter().any(|l| l.from_node == node && l.to_node == sw),
                    "{node} is not cabled to {sw}"
                );
            }
        }
        // Every link endpoint refers to an existing node and port.
        for l in &g.links {
            for (n, p) in [(&l.from_node, &l.from_port), (&l.to_node, &l.to_port)] {
                let node = g.nodes.iter().find(|x| &x.id == n).unwrap_or_else(|| panic!("no node {n}"));
                assert!(node.ports.iter().any(|x| &x.id == p), "{n} has no port {p}");
            }
        }
    }
}
