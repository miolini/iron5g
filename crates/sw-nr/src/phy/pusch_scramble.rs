//! Msg3 PUSCH data scrambling from TS 38.211 §6.3.1.1.

use super::dl_sch_scramble::{scramble_dl_sch_codeword, DlSchScramblingError};

/// Scramble one Msg3 UL-SCH codeword (`q=0`) with TC-RNTI and the default
/// serving-cell identity. Msg3 uses the cell identity in this clause's
/// default branch; this API does not accept dedicated dataScramblingIdentityPUSCH.
pub fn scramble_msg3_pusch_codeword(
    rate_matched_bits: &[u8],
    tc_rnti: u16,
    physical_cell_id: u16,
) -> Result<Vec<u8>, DlSchScramblingError> {
    if physical_cell_id > 1007 {
        return Err(DlSchScramblingError::InvalidScramblingIdentity(
            physical_cell_id,
        ));
    }
    scramble_dl_sch_codeword(rate_matched_bits, tc_rnti, 0, physical_cell_id)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
