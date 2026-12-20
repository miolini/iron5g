//! UE-side 4-step random-access contention resolution (TS 38.321 V19.4.0 section 5.1.5).

use super::msgs::decode_ue_contention_resolution_identity_transport_block;
#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ContentionResolutionError {
    InvalidTemporaryCRnti(u16),
    InvalidRadioTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NrRadioSymbolTime {
    pub system_frame_number: u16,
    pub slot_in_frame: u8,
    /// Symbol 14 represents the first symbol after a full slot.
    pub symbol: u8,
}

impl NrRadioSymbolTime {
    fn absolute_symbol(self) -> Result<u64, ContentionResolutionError> {
        if self.system_frame_number > 1023 || self.slot_in_frame >= 20 || self.symbol > 14 {
            return Err(ContentionResolutionError::InvalidRadioTime);
        }
        const SYMBOLS_PER_FRAME: u64 = 20 * 14;
        const SYMBOLS_PER_HYPERFRAME: u64 = 1024 * SYMBOLS_PER_FRAME;
        Ok((u64::from(self.system_frame_number) * SYMBOLS_PER_FRAME
            + u64::from(self.slot_in_frame) * 14
            + u64::from(self.symbol))
            % SYMBOLS_PER_HYPERFRAME)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ContentionResolutionFailure {
    TimerExpired,
    MissingIdentity,
    IdentityMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ContentionResolutionState {
    Pending,
    Succeeded { c_rnti: u16 },
    Failed(ContentionResolutionFailure),
}

/// UE-side 4-step random-access contention resolution for an ordinary 48-bit
/// UL-CCCH Msg3. The caller starts this when Msg3 transmission ends and feeds
/// successfully decoded TC-RNTI TBs plus their radio time. A valid TC-RNTI
/// PDCCH with failed PDSCH CRC leaves the timer running; a decoded TB stops
/// the timer and succeeds only when LCID 62 echoes the Msg3 CCCH identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct FourStepContentionResolution {
    temporary_c_rnti: Option<u16>,
    msg3_ccch_sdu: [u8; 6],
    timer_start: u64,
    timer_symbols: u64,
    state: ContentionResolutionState,
}

impl FourStepContentionResolution {
    pub fn after_msg3_transmission(
        temporary_c_rnti: u16,
        msg3_ccch_sdu: [u8; 6],
        first_symbol_after_msg3: NrRadioSymbolTime,
        timer: crate::phy::Sib1RaContentionResolutionTimer,
    ) -> Result<Self, ContentionResolutionError> {
        if temporary_c_rnti == 0 {
            return Err(ContentionResolutionError::InvalidTemporaryCRnti(
                temporary_c_rnti,
            ));
        }
        let timer_start = first_symbol_after_msg3.absolute_symbol()?;
        let duration_ms: u8 = match timer {
            crate::phy::Sib1RaContentionResolutionTimer::Sf8 => 8,
            crate::phy::Sib1RaContentionResolutionTimer::Sf16 => 16,
            crate::phy::Sib1RaContentionResolutionTimer::Sf24 => 24,
            crate::phy::Sib1RaContentionResolutionTimer::Sf32 => 32,
            crate::phy::Sib1RaContentionResolutionTimer::Sf40 => 40,
            crate::phy::Sib1RaContentionResolutionTimer::Sf48 => 48,
            crate::phy::Sib1RaContentionResolutionTimer::Sf56 => 56,
            crate::phy::Sib1RaContentionResolutionTimer::Sf64 => 64,
        };
        Ok(Self {
            temporary_c_rnti: Some(temporary_c_rnti),
            msg3_ccch_sdu,
            timer_start,
            timer_symbols: u64::from(duration_ms) * 28, // μ=1: 2 slots/ms × 14 symbols/slot.
            state: ContentionResolutionState::Pending,
        })
    }

    pub fn state(&self) -> ContentionResolutionState {
        self.state
    }

    pub fn temporary_c_rnti(&self) -> Option<u16> {
        self.temporary_c_rnti
    }

    pub fn advance_to(
        &mut self,
        time: NrRadioSymbolTime,
    ) -> Result<ContentionResolutionState, ContentionResolutionError> {
        if self.state != ContentionResolutionState::Pending {
            return Ok(self.state);
        }
        let now = time.absolute_symbol()?;
        const SYMBOLS_PER_HYPERFRAME: u64 = 1024 * 20 * 14;
        let elapsed = (now + SYMBOLS_PER_HYPERFRAME - self.timer_start) % SYMBOLS_PER_HYPERFRAME;
        if elapsed >= self.timer_symbols {
            self.fail(ContentionResolutionFailure::TimerExpired);
        }
        Ok(self.state)
    }

    /// Process a MAC TB from a PDSCH whose PDCCH CRC was checked against
    /// `addressed_rnti`. CRC failure at PDSCH is represented by `None` and
    /// keeps contention resolution pending until timer expiry.
    pub fn observe_downlink_tb(
        &mut self,
        addressed_rnti: u16,
        decoded_transport_block: Option<&[u8]>,
        time: NrRadioSymbolTime,
    ) -> Result<ContentionResolutionState, ContentionResolutionError> {
        if self.advance_to(time)? != ContentionResolutionState::Pending {
            return Ok(self.state);
        }
        if Some(addressed_rnti) != self.temporary_c_rnti {
            return Ok(self.state);
        }
        let Some(transport_block) = decoded_transport_block else {
            return Ok(self.state);
        };
        let identity =
            match decode_ue_contention_resolution_identity_transport_block(transport_block) {
                Ok(identity) => identity,
                Err(_) => {
                    self.fail(ContentionResolutionFailure::MissingIdentity);
                    return Ok(self.state);
                }
            };
        self.observe_downlink_identity(addressed_rnti, Some(identity), time)
    }

    /// Apply the already-decoded contention-resolution identity from a MAC
    /// PDU that may also contain a DL-CCCH SDU.
    pub fn observe_downlink_identity(
        &mut self,
        addressed_rnti: u16,
        decoded_identity: Option<[u8; 6]>,
        time: NrRadioSymbolTime,
    ) -> Result<ContentionResolutionState, ContentionResolutionError> {
        if self.advance_to(time)? != ContentionResolutionState::Pending {
            return Ok(self.state);
        }
        if Some(addressed_rnti) != self.temporary_c_rnti {
            return Ok(self.state);
        }
        let Some(identity) = decoded_identity else {
            return Ok(self.state);
        };
        if identity != self.msg3_ccch_sdu {
            self.fail(ContentionResolutionFailure::IdentityMismatch);
            return Ok(self.state);
        }
        let c_rnti = self.temporary_c_rnti.take().expect("pending TC-RNTI");
        self.state = ContentionResolutionState::Succeeded { c_rnti };
        Ok(self.state)
    }

    fn fail(&mut self, reason: ContentionResolutionFailure) {
        self.temporary_c_rnti = None;
        self.state = ContentionResolutionState::Failed(reason);
    }
}
