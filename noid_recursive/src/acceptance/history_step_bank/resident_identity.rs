//! Reuse a fresh structural digest while its exact immutable matrix is live.

use noid_ivc_core::field_r1cs::FieldR1cs;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock, Weak},
};

#[derive(Default)]
struct IdentityCache(Mutex<VecDeque<Entry>>);

struct Entry {
    matrix: Weak<FieldR1cs>,
    digest: [u8; 32],
}

impl IdentityCache {
    const CAPACITY: usize = 8;

    fn get(&self, matrix: &Arc<FieldR1cs>) -> Option<[u8; 32]> {
        let mut entries = self.0.lock().ok()?;
        entries.retain(|entry| entry.matrix.strong_count() != 0);
        let index = entries.iter().position(|entry| {
            entry
                .matrix
                .upgrade()
                .is_some_and(|live| Arc::ptr_eq(&live, matrix))
        })?;
        let entry = entries.remove(index)?;
        let result = entry.digest;
        entries.push_back(entry);
        Some(result)
    }

    fn remember(&self, matrix: &Arc<FieldR1cs>, digest: [u8; 32]) {
        let Ok(mut entries) = self.0.lock() else {
            return;
        };
        entries.retain(|entry| {
            entry.matrix.strong_count() != 0 && !entry.matrix.ptr_eq(&Arc::downgrade(matrix))
        });
        while entries.len() >= Self::CAPACITY {
            entries.pop_front();
        }
        entries.push_back(Entry {
            matrix: Arc::downgrade(matrix),
            digest,
        });
    }

    fn digest(&self, matrix: &Arc<FieldR1cs>) -> [u8; 32] {
        if let Some(digest) = self.get(matrix) {
            return digest;
        }
        // A live Arc prevents mutation of the public CSR arrays. A subsequent
        // Arc::make_mut detaches them to a new allocation and cannot hit this
        // entry. Weak ownership retains no CSR payload after the last owner.
        let digest = matrix.structural_statement_digest();
        self.remember(matrix, digest);
        digest
    }
}

static CACHE: OnceLock<IdentityCache> = OnceLock::new();

pub(super) fn digest(matrix: &Arc<FieldR1cs>) -> [u8; 32] {
    CACHE.get_or_init(IdentityCache::default).digest(matrix)
}

#[cfg(all(feature = "research-wide-state", feature = "research-binary-hash"))]
pub(super) fn read_authenticated(
    reader: &mut impl std::io::Read,
    shape: noid_ivc_core::proof::FieldShape,
    expected: [u8; 32],
    max_bytes: usize,
) -> Result<Arc<FieldR1cs>, noid_ivc_core::field_r1cs::FieldR1csArtifactError> {
    let matrix = Arc::new(FieldR1cs::read_artifact(
        reader, shape, expected, max_bytes,
    )?);
    matrix.seed_statement_digest(expected);
    CACHE
        .get_or_init(IdentityCache::default)
        .remember(&matrix, expected);
    Ok(matrix)
}

#[cfg(all(feature = "research-wide-state", feature = "research-binary-hash"))]
pub(super) unsafe fn read_build_authenticated(
    canonical: &[u8],
    seal: noid_ivc_core::field_r1cs::BuildAuthenticatedFieldR1csSeal,
) -> Result<Arc<FieldR1cs>, noid_ivc_core::field_r1cs::FieldR1csArtifactError> {
    // SAFETY: the caller passes the immutable payload that minted the seal.
    let matrix =
        Arc::new(unsafe { FieldR1cs::read_build_authenticated_artifact(canonical, seal) }?);
    let expected = seal.statement_digest();
    CACHE
        .get_or_init(IdentityCache::default)
        .remember(&matrix, expected);
    Ok(matrix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use noid_ivc_core::field_r1cs::synthetic_satisfiable;

    fn matrix(seed: u64) -> Arc<FieldR1cs> {
        Arc::new(synthetic_satisfiable(7, 7, seed).0)
    }

    #[test]
    fn only_exact_live_ownership_reuses_a_structural_identity() {
        let cache = IdentityCache::default();
        let a = matrix(7);
        assert_eq!(cache.get(&a), None);
        let expected = a.structural_statement_digest();
        assert_eq!(cache.digest(&a), expected);
        let shared = Arc::clone(&a);
        assert_eq!(cache.get(&shared), Some(expected));
        let distinct = Arc::new((*a).clone());
        assert_eq!(cache.get(&distinct), None);
        assert_eq!(cache.digest(&distinct), expected);
    }

    #[test]
    fn a_seeded_digest_cannot_authenticate_different_rows() {
        let cache = IdentityCache::default();
        let original = matrix(7);
        let expected = cache.digest(&original);
        let other = matrix(19);
        other.seed_statement_digest(expected);
        let actual = other.structural_statement_digest();
        assert_ne!(actual, expected);
        assert_eq!(cache.digest(&other), actual);
        assert_eq!(cache.get(&other), Some(actual));
    }

    #[test]
    fn copy_on_write_mutation_detaches_from_the_checked_identity() {
        let cache = IdentityCache::default();
        let original = matrix(7);
        let expected = cache.digest(&original);
        let mut changed = Arc::clone(&original);
        let resident = Arc::make_mut(&mut changed);
        resident.useful_rows -= 1;
        assert!(!Arc::ptr_eq(&original, &changed));
        assert_eq!(cache.get(&changed), None);
        assert_ne!(cache.digest(&changed), expected);
        assert_eq!(cache.get(&original), Some(expected));
    }

    #[test]
    fn bounded_weak_cache_releases_payload_and_discards_expired_entries() {
        let cache = IdentityCache::default();
        let matrices: Vec<_> = (0..IdentityCache::CAPACITY + 3)
            .map(|index| matrix(index as u64 + 23))
            .collect();
        for matrix in &matrices {
            cache.digest(matrix);
            assert_eq!(Arc::strong_count(matrix), 1);
        }
        assert_eq!(cache.0.lock().unwrap().len(), IdentityCache::CAPACITY);
        assert_eq!(cache.get(&matrices[0]), None);
        let weak = Arc::downgrade(matrices.last().unwrap());
        drop(matrices);
        assert!(weak.upgrade().is_none());
        let new = matrix(99);
        assert_eq!(cache.get(&new), None);
        assert!(cache.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_poisoned_identity_cache_falls_back_to_the_full_scan() {
        let cache = IdentityCache::default();
        let matrix = matrix(7);
        let expected = matrix.structural_statement_digest();
        let _ = std::panic::catch_unwind(|| {
            let _guard = cache.0.lock().unwrap();
            panic!("poison test");
        });
        assert_eq!(cache.digest(&matrix), expected);
    }
}
