//! Bounded RAR UL-grant packing and Msg3 slot resolution for the selected
//! n48, 30 kHz, full-slot TDD profile.

use super::{Sib1PdschMappingType, Sib1PuschConfigCommon};

const SLOTS_PER_FRAME: u64 = 20;
const SFN_CYCLE: u64 = 1024 * SLOTS_PER_FRAME;
const N48_TDD_PERIOD_SLOTS: u64 = 10;
const RAR_UL_GRANT_DELTA_MU1: u64 = 3;
const SLOT_SCALE_MU1: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RarUplinkGrantFields {
    pub frequency_hopping: bool,
    pub frequency_resource_indication: u16,
    pub time_resource_assignment: u8,
    pub mcs: u8,
    pub tpc_command: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Msg3GrantSchedule {
    pub grant: u32,
    pub time_resource_assignment: u8,
    pub frequency_resource_indication: u16,
    pub start_prb: u16,
    pub prb_count: u16,
    pub cell_specific_koffset: u8,
    pub target_system_frame_number: u16,
    pub target_slot_in_frame: u8,
    pub mcs: u8,
    pub start_symbol: u8,
    pub symbol_count: u8,
    pub mapping_type: Sib1PdschMappingType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RarUplinkGrantError {
    InvalidField,
    InvalidBandwidthPart,
    InvalidFrequencyAllocation,
    MissingCommonTimeDomainAllocation,
    NoCommonTimeDomainAllocationFitsN48Uplink,
    InvalidStartLengthIndicator(u8),
    UnsupportedPuschMappingType(Sib1PdschMappingType),
    InvalidRadioTime,
}

/// Pack the FR1 non-shared-spectrum RAR UL grant in TS 38.213 Table 8.2-1
/// MSB-to-LSB order. CSI request is reserved and therefore set to zero.
pub fn pack_rar_uplink_grant(fields: RarUplinkGrantFields) -> Result<u32, RarUplinkGrantError> {
    if fields.frequency_resource_indication >= (1 << 14)
        || fields.time_resource_assignment >= 16
        || fields.mcs >= 16
        || fields.tpc_command >= 8
    {
        return Err(RarUplinkGrantError::InvalidField);
    }
    Ok((u32::from(fields.frequency_hopping) << 26)
        | (u32::from(fields.frequency_resource_indication) << 12)
        | (u32::from(fields.time_resource_assignment) << 8)
        | (u32::from(fields.mcs) << 4)
        | (u32::from(fields.tpc_command) << 1))
}

/// Derive a configured RAR grant for a 106-PRB n48 UL BWP and the selected
/// 7-DL/3-UL pattern. The common PUSCH list row index is carried in the four-bit
/// grant field; only rows with explicit K2 and an SLIV covering valid symbols
/// are considered. TS 38.214 Table 6.1.2.1.1-5 contributes Δ=3 slots for μ=1;
/// TS 38.213 §8.3 adds 2^μ * cellSpecificKoffset (zero when not configured).
pub fn resolve_n48_msg3_rar_grant(
    rar_system_frame_number: u16,
    rar_slot_in_frame: u8,
    pusch_common: &Sib1PuschConfigCommon,
    ul_bwp_prb_count: u16,
    start_prb: u16,
    prb_count: u16,
    mcs: u8,
    tpc_command: u8,
    cell_specific_koffset: u8,
) -> Result<N48Msg3GrantSchedule, RarUplinkGrantError> {
    if rar_system_frame_number > 1023 || rar_slot_in_frame >= 20 {
        return Err(RarUplinkGrantError::InvalidRadioTime);
    }
    // With a 14-bit FR1 non-shared RAR frequency assignment, every possible
    // type-1 RIV fits through 180 RB. Wider BWPs need the TS 38.213 extension
    // behavior and are outside this resolver.
    if ul_bwp_prb_count == 0 || ul_bwp_prb_count > 180 {
        return Err(RarUplinkGrantError::InvalidBandwidthPart);
    }
    if prb_count == 0
        || start_prb >= ul_bwp_prb_count
        || start_prb.saturating_add(prb_count) > ul_bwp_prb_count
    {
        return Err(RarUplinkGrantError::InvalidFrequencyAllocation);
    }
    let allocations = pusch_common
        .time_domain_allocations
        .as_deref()
        .ok_or(RarUplinkGrantError::MissingCommonTimeDomainAllocation)?;
    if allocations.len() > 16 {
        return Err(RarUplinkGrantError::InvalidField);
    }

    let rar_absolute_slot =
        u64::from(rar_system_frame_number) * SLOTS_PER_FRAME + u64::from(rar_slot_in_frame);
    for (tdra_index, allocation) in allocations.iter().enumerate() {
        if tdra_index >= 16 {
            break;
        }
        let Some(k2) = allocation.k2 else {
            continue;
        };
        if k2 > 32 {
            return Err(RarUplinkGrantError::InvalidField);
        }
        if allocation.mapping_type != Sib1PdschMappingType::TypeA {
            return Err(RarUplinkGrantError::UnsupportedPuschMappingType(
                allocation.mapping_type,
            ));
        }
        let Some((start_symbol, symbol_count)) = decode_sliv(allocation.start_symbol_and_length)
        else {
            return Err(RarUplinkGrantError::InvalidStartLengthIndicator(
                allocation.start_symbol_and_length,
            ));
        };
        // TS 38.214 Table 6.1.2.1-1 permits Type A only from symbol 0,
        // with four through fourteen symbols for normal cyclic prefix.
        if start_symbol != 0 || !(4..=14).contains(&symbol_count) {
            return Err(RarUplinkGrantError::InvalidStartLengthIndicator(
                allocation.start_symbol_and_length,
            ));
        }
        let target_absolute_slot = rar_absolute_slot
            + u64::from(k2)
            + RAR_UL_GRANT_DELTA_MU1
            + SLOT_SCALE_MU1 * u64::from(cell_specific_koffset);
        // This cell profile has seven complete DL slots followed by three
        // complete UL slots in each ten-slot TDD period.
        if target_absolute_slot % N48_TDD_PERIOD_SLOTS < 7 {
            continue;
        }
        let (target_system_frame_number, target_slot_in_frame) =
            split_absolute_slot(target_absolute_slot);
        let frequency_resource_indication = encode_riv(ul_bwp_prb_count, start_prb, prb_count)?;
        let time_resource_assignment = tdra_index as u8;
        let grant = pack_rar_uplink_grant(RarUplinkGrantFields {
            frequency_hopping: false,
            frequency_resource_indication,
            time_resource_assignment,
            mcs,
            tpc_command,
        })?;
        return Ok(N48Msg3GrantSchedule {
            grant,
            time_resource_assignment,
            frequency_resource_indication,
            start_prb,
            prb_count,
            cell_specific_koffset,
            target_system_frame_number,
            target_slot_in_frame,
            mcs,
            start_symbol,
            symbol_count,
            mapping_type: allocation.mapping_type,
        });
    }
    Err(RarUplinkGrantError::NoCommonTimeDomainAllocationFitsN48Uplink)
}

/// Unpack the 27-bit FR1 RAR UL grant (TS 38.213 Table 8.2-1), the inverse of
/// [`pack_rar_uplink_grant`]. The CSI request bit is reserved.
pub fn unpack_rar_uplink_grant(grant: u32) -> Result<RarUplinkGrantFields, RarUplinkGrantError> {
    if grant >> 27 != 0 || grant & 1 != 0 {
        return Err(RarUplinkGrantError::InvalidField);
    }
    Ok(RarUplinkGrantFields {
        frequency_hopping: (grant >> 26) & 1 != 0,
        frequency_resource_indication: ((grant >> 12) & 0x3fff) as u16,
        time_resource_assignment: ((grant >> 8) & 0xf) as u8,
        mcs: ((grant >> 4) & 0xf) as u8,
        tpc_command: ((grant >> 1) & 0x7) as u8,
    })
}

/// Type-1 RIV (TS 38.214 §6.1.2.2.2) back to `(start, length)` PRBs.
pub fn decode_riv(n_rb: u16, riv: u16) -> Option<(u16, u16)> {
    for length in 1..=n_rb {
        for start in 0..=(n_rb - length) {
            if encode_riv(n_rb, start, length) == Ok(riv) {
                return Some((start, length));
            }
        }
    }
    None
}

/// UE-side Msg3 schedule from a received RAR grant: unpack the fields, decode
/// the RIV against the UL BWP size, then resolve the K2/Delta slot with the
/// same common-PUSCH-config rule the gNB used. The result must reproduce the
/// grant bits exactly (the TDRA row is the one the resolver selects).
pub fn resolve_n48_msg3_schedule_from_rar_grant(
    grant: u32,
    rar_system_frame_number: u16,
    rar_slot_in_frame: u8,
    pusch_common: &Sib1PuschConfigCommon,
    ul_bwp_prb_count: u16,
    cell_specific_koffset: u8,
) -> Result<N48Msg3GrantSchedule, RarUplinkGrantError> {
    let fields = unpack_rar_uplink_grant(grant)?;
    if fields.frequency_hopping {
        return Err(RarUplinkGrantError::InvalidField);
    }
    let (start, length) = decode_riv(ul_bwp_prb_count, fields.frequency_resource_indication)
        .ok_or(RarUplinkGrantError::InvalidFrequencyAllocation)?;
    let schedule = resolve_n48_msg3_rar_grant(
        rar_system_frame_number,
        rar_slot_in_frame,
        pusch_common,
        ul_bwp_prb_count,
        start,
        length,
        fields.mcs,
        fields.tpc_command,
        cell_specific_koffset,
    )?;
    if schedule.grant != grant {
        return Err(RarUplinkGrantError::InvalidField);
    }
    Ok(schedule)
}

fn encode_riv(n_rb: u16, start: u16, length: u16) -> Result<u16, RarUplinkGrantError> {
    if n_rb == 0 || length == 0 || start.saturating_add(length) > n_rb {
        return Err(RarUplinkGrantError::InvalidFrequencyAllocation);
    }
    let n = u32::from(n_rb);
    let s = u32::from(start);
    let l = u32::from(length);
    let riv = if l - 1 <= n / 2 {
        n * (l - 1) + s
    } else {
        n * (n - l + 1) + (n - 1 - s)
    };
    u16::try_from(riv).map_err(|_| RarUplinkGrantError::InvalidFrequencyAllocation)
}

fn decode_sliv(sliv: u8) -> Option<(u8, u8)> {
    for start in 0u8..14 {
        for length in 1u8..=(14 - start) {
            let encoded = if length - 1 <= 7 {
                14 * (length - 1) + start
            } else {
                14 * (14 - length) + (13 - start)
            };
            if encoded == sliv {
                return Some((start, length));
            }
        }
    }
    None
}

fn split_absolute_slot(absolute_slot: u64) -> (u16, u8) {
    let slot = absolute_slot % SFN_CYCLE;
    (
        (slot / SLOTS_PER_FRAME) as u16,
        (slot % SLOTS_PER_FRAME) as u8,
    )
}
