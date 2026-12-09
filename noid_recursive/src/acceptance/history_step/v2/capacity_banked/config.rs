// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use super::*;
use noid_ivc_core::public_io::WitnessSlice;

/// Stable wire identifiers for the three proof classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    Small = 0,
    Large = 1,
    Native = noid_chain::history_step::HISTORY_STEP_NATIVE_CLASS_ID,
}

impl Class {
    pub const ALL: [Self; 3] = [Self::Small, Self::Large, Self::Native];
    pub const PROOF_HASH_CLASSES: [Self; 1] = [Self::Native];
    pub const fn index(self) -> usize {
        self as usize
    }
    pub const fn wire_id(self) -> u8 {
        self as u8
    }
    pub fn from_wire(id: u8) -> Result<Self, V2Error> {
        match id {
            0 => Ok(Self::Small),
            1 => Ok(Self::Large),
            noid_chain::history_step::HISTORY_STEP_NATIVE_CLASS_ID => Ok(Self::Native),
            _ => Err(V2Error::Io),
        }
    }
}

/// Three resource profiles sharing one activation and interpreter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    classes: [V2Config; 3],
    fused_pins: bool,
    linear_rows: bool,
    product_aliases: bool,
    shared_m24: bool,
}

impl Config {
    pub fn new(small: V2Config, large: V2Config, native: V2Config) -> Result<Self, V2Error> {
        let native_log = native.outer_m();
        let supported_native_log =
            native_log == 24 || cfg!(feature = "research-wide-state") && native_log == 25;
        if small.authorization_activation().is_none()
            || small.outer_m() != 23
            || large.outer_m() != 24
            || small.pages() >= large.pages()
            || !(matches!(large.pages(), 192 | 206 | 207 | 209 | 210 | 211 | 223 | 255)
                || large.native_header_capacity().is_some() && large.pages() == 176)
            || small.schedule() != large.schedule()
            || small.authorization_activation() != large.authorization_activation()
            || small.proof_hash_activation() != large.proof_hash_activation()
            || small.native_header_capacity().is_some() != large.native_header_capacity().is_some()
            || !supported_native_log
            || native.pages() != small.pages() && !cfg!(feature = "research-single-class")
            || native.schedule() != small.schedule()
            || native.authorization_activation() != small.authorization_activation()
            || native.proof_hash_activation() != small.proof_hash_activation()
            || native.native_sequential_config().is_none()
        {
            return Err(V2Error::Runtime);
        }
        Ok(Self {
            classes: [small, large, native],
            fused_pins: false,
            linear_rows: false,
            product_aliases: false,
            shared_m24: false,
        })
    }
    pub fn with_proof_hash_update(mut self, height: u64) -> Result<Self, V2Error> {
        for class in &mut self.classes {
            *class = class.with_proof_hash_update(height)?;
        }
        self.shared_m24 = false;
        Ok(self)
    }

    pub fn with_packed_native_update(self, height: u64, native: V2Config) -> Result<Self, V2Error> {
        use Class::Native;
        if !cfg!(feature = "research-wide-state") {
            return Err(V2Error::Boundary);
        }
        let mut next = self.with_proof_hash_update(height)?;
        let old = next.class(Native);
        let old_trade = old.native_sequential_config().ok_or(V2Error::Boundary)?;
        let new_trade = native.native_sequential_config().ok_or(V2Error::Boundary)?;
        if old.outer_m() != 24
            || native.outer_m() != 25
            || native.schedule() != old.schedule()
            || native.authorization_activation() != old.authorization_activation()
            || native.proof_hash_activation() != Some(height)
            || native.pages() < old.pages()
            || native.max_live_inputs() < old.max_live_inputs()
            || native.contract_slots() < old.contract_slots()
            || native.native_header_capacity() < old.native_header_capacity()
            || native.native_action_capacity() < old.native_action_capacity()
            || new_trade.markets < old_trade.markets
            || new_trade.policies < old_trade.policies
            || new_trade.funding < old_trade.funding
        {
            return Err(V2Error::Boundary);
        }
        next.classes[Native.index()] = native;
        if next.active_classes() != [Native] {
            return Err(V2Error::Boundary);
        }
        Ok(next)
    }

    pub fn with_fused_pins(mut self) -> Self {
        self.fused_pins = true;
        self
    }
    pub fn with_reused_linear_rows(mut self) -> Self {
        self.linear_rows = true;
        self
    }
    pub fn with_product_aliases(mut self) -> Self {
        self.product_aliases = true;
        self
    }
    pub fn with_shared_m24(mut self) -> Self {
        self.shared_m24 = self.is_active(Class::Large);
        self
    }
    pub fn shared_m24(self) -> bool {
        self.shared_m24
    }
    pub fn product_aliases(self) -> bool {
        self.product_aliases
    }
    pub fn reuses_linear_rows(self) -> bool {
        self.linear_rows
    }
    pub fn fused_pins(self) -> bool {
        self.fused_pins
    }
    pub fn class(self, class: Class) -> V2Config {
        self.classes[class.index()]
    }
    /// The proof-hash successor uses the Native relation for every block.
    /// The Native wire ID is preserved across the boundary.
    pub fn active_classes(self) -> &'static [Class] {
        if self.classes[0].proof_hash_activation().is_some() {
            &Class::PROOF_HASH_CLASSES
        } else {
            &Class::ALL
        }
    }
    pub fn is_active(self, class: Class) -> bool {
        self.active_classes().contains(&class)
    }
    pub fn class_position(self, class: Class) -> Result<usize, V2Error> {
        self.active_classes()
            .iter()
            .position(|candidate| *candidate == class)
            .ok_or(V2Error::Runtime)
    }
    pub fn class_from_wire(self, id: u8) -> Result<Class, V2Error> {
        let class = Class::from_wire(id)?;
        self.class_position(class)?;
        Ok(class)
    }
    pub fn for_pages(self, pages: usize) -> Result<Class, V2Error> {
        self.active_classes()
            .iter()
            .copied()
            .find(|c| self.class(*c).pages() == pages)
            .ok_or(V2Error::Runtime)
    }
    pub fn activation_height(self) -> u64 {
        self.classes[0].activation_height()
    }
    pub fn schedule(self) -> noid_chain::consensus::forks::ForkSchedule {
        self.classes[0].schedule()
    }
    pub fn io_spec(self) -> PublicIoSpec {
        PublicIoSpec {
            io_slice: WitnessSlice {
                log2_len: 9,
                index: 1,
            },
            io_len: self.io_len(),
            claims: Vec::new(),
        }
    }
    pub(super) fn accumulator_start(self) -> usize {
        Lane::for_class(self, Class::Native).live + 1
    }
    pub(super) fn io_len(self) -> usize {
        self.accumulator_start() + 10
    }
    pub(super) fn identity_bytes(self) -> Vec<u8> {
        let mut bytes: Vec<u8> = self
            .classes
            .into_iter()
            .flat_map(V2Config::identity_bytes)
            .collect();
        if self.classes[0].proof_hash_activation().is_some() {
            if self.class(Class::Native).outer_m() == 24 {
                bytes.extend_from_slice(b"single-native-class-v1");
            } else {
                bytes.extend_from_slice(b"single-native-class-research-v1");
            }
        }
        if self.class(Class::Native).outer_m() == 25 {
            bytes.extend_from_slice(b"virtual-25-source-research-v1");
        }
        if self.fused_pins {
            bytes.extend_from_slice(b"fused-boolean-pins-v1");
        }
        if self.linear_rows {
            bytes.extend_from_slice(b"reused-linear-rows-v1");
        }
        if self.product_aliases {
            bytes.extend_from_slice(b"symbolic-product-aliases-v2");
        }
        if self.shared_m24 {
            bytes.extend_from_slice(b"shared-m24-parent-verifier-v1");
        }
        bytes
    }
}

pub(super) const BASE: usize = 0;
pub(super) const TIP_CLASS: usize = 1;
pub(super) const BANK: usize = 2;
pub(super) const MATRIX: usize = 4;
pub(super) const POST: usize = 10;
pub(super) const ORIGIN: usize = 16;
pub(super) const ORIGIN_ID: usize = 18;
pub(super) const ORIGIN_ACC: usize = 20;
pub(super) const POINT: usize = 30;

#[derive(Clone, Copy)]
pub(super) struct Lane {
    pub point: usize,
    pub value: usize,
    pub live: usize,
}
impl Lane {
    pub fn for_class(config: Config, class: Class) -> Self {
        let point = match class {
            Class::Small => POINT,
            Class::Large => 127,
            Class::Native => 228,
        };
        let value = point + 2 * (2 * config.class(class).outer_m() + 1);
        Self {
            point,
            value,
            live: value + 2,
        }
    }
    pub fn point_len(self) -> usize {
        (self.value - self.point) / 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_hash_profile_uses_native_for_all_blocks() {
        let schedule = noid_chain::consensus::forks::ForkSchedule::new(
            Some(5),
            noid_chain::consensus::forks::V2Activation::new(10, 30),
        )
        .unwrap();
        let ordinary = |m, pages| {
            V2Config::with_limits(m, pages, 504, 63, schedule)
                .unwrap()
                .with_authorization_update(24)
                .unwrap()
                .with_native_assets(0)
                .unwrap()
        };
        let small = ordinary(23, 63);
        let large = ordinary(24, 206);
        let native_log = if cfg!(feature = "research-wide-state") {
            25
        } else {
            24
        };
        let native = ordinary(native_log, 63).with_native_sequential_finance(5, 128,
            crate::acceptance::trace::native_assets::sequential_trade::kernel::TradeKernelConfig {
                markets: 4, policies: 48, funding: 64,
            }).unwrap();
        let previous = Config::new(small, large, native).unwrap();
        let next = previous.with_proof_hash_update(40).unwrap();
        assert_eq!(previous.active_classes(), &Class::ALL);
        assert_eq!(previous.class_from_wire(1).unwrap(), Class::Large);
        assert_eq!(next.active_classes(), &[Class::Native]);
        assert!(next.class_from_wire(0).is_err());
        assert!(next.class_from_wire(1).is_err());
        assert_eq!(next.for_pages(63).unwrap(), Class::Native);
        assert!(next.for_pages(206).is_err());
        assert_eq!(next.class_from_wire(2).unwrap(), Class::Native);
        assert_eq!(next.class_position(Class::Native).unwrap(), 0);
        assert_eq!(
            Lane::for_class(next, Class::Native).point_len(),
            2 * native_log + 1
        );
        for class in [Class::Small, Class::Native] {
            let old = previous.class(class);
            let new = next.class(class);
            assert_eq!(
                (
                    old.pages(),
                    old.max_live_inputs(),
                    old.contract_slots(),
                    old.outer_m()
                ),
                (
                    new.pages(),
                    new.max_live_inputs(),
                    new.contract_slots(),
                    new.outer_m()
                )
            );
        }
    }
}
