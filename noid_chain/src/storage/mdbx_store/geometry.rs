// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Paranoid Zero.

use std::{io::ErrorKind, path::Path};

use libmdbx::{Database, DatabaseOptions, Mode, NoWriteMap, ReadWriteOptions, SyncMode};

// MDBX reserves the entire upper limit in virtual address space. The preferred
// 1 TiB covers the theoretical live-state ceiling, but cannot fit on a 39-bit
// ARM kernel. Smaller limits let such hosts open the same database format.
const MAP_LIMITS: [u64; 5] = [1 << 40, 1 << 38, 1 << 36, 1 << 34, 1 << 32];

fn options(max_size: isize) -> DatabaseOptions {
    DatabaseOptions {
        max_tables: Some(super::N_TABLES),
        mode: Mode::ReadWrite(ReadWriteOptions {
            sync_mode: SyncMode::Durable,
            min_size: Some(4 * 1024 * 1024),
            max_size: Some(max_size),
            growth_step: Some(64 * 1024 * 1024),
            ..Default::default()
        }),
        // Reuse recent contiguous retired pages before scanning older GC rows.
        liforeclaim: true,
        // Keep MDBX's native page-size selection. Existing databases retain
        // their page size, including 4 KiB databases opened on 16 KiB hosts.
        ..Default::default()
    }
}

fn address_space_exhausted(error: &libmdbx::Error) -> bool {
    match error {
        libmdbx::Error::Other(code) => {
            std::io::Error::from_raw_os_error(*code).kind() == ErrorKind::OutOfMemory
        }
        libmdbx::Error::UnableExtendMapsize => true,
        _ => false,
    }
}

pub(super) fn open(path: &Path) -> libmdbx::Result<Database<NoWriteMap>> {
    let mut limits = MAP_LIMITS
        .into_iter()
        .filter_map(|n| isize::try_from(n).ok())
        .peekable();
    while let Some(limit) = limits.next() {
        match Database::open_with_options(path, options(limit)) {
            Ok(db) => {
                let page_size = u64::from(db.stat()?.page_size());
                set_allocator_option(
                    &db,
                    mdbx_sys::MDBX_opt_rp_augment_limit,
                    (super::MDBX_RECLAIM_SEARCH_BYTES / page_size)
                        .max(super::MDBX_RECLAIM_MIN_PAGES),
                )?;
                set_reclaim_time_budget(&db, super::MDBX_RECLAIM_TIME_BUDGET)?;
                if limit as u64 != MAP_LIMITS[0] {
                    tracing::info!(
                        map_limit_gib = db.info()?.map_size() / (1 << 30),
                        "MDBX selected a smaller virtual mapping for this host"
                    );
                }
                return Ok(db);
            }
            Err(error) if address_space_exhausted(&error) && limits.peek().is_some() => {}
            Err(error) => return Err(error),
        }
    }
    Err(libmdbx::Error::TooLarge)
}

pub(super) fn set_reclaim_time_budget(
    db: &Database<NoWriteMap>,
    budget: u64,
) -> libmdbx::Result<()> {
    set_allocator_option(db, mdbx_sys::MDBX_opt_gc_time_limit, budget)
}

pub(super) fn set_allocator_option(
    db: &Database<NoWriteMap>,
    option: mdbx_sys::MDBX_option_t,
    value: u64,
) -> libmdbx::Result<()> {
    // SAFETY: `db` holds a live environment for the duration of this call.
    // Both supported options affect only process-local allocation policy.
    let result = unsafe { mdbx_sys::mdbx_env_set_option(db.ptr().0, option, value) };
    if result == mdbx_sys::MDBX_SUCCESS as i32 {
        Ok(())
    } else {
        Err(libmdbx::Error::from_err_code(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libmdbx::{PageSize, TableFlags, WriteFlags};

    fn write_marker(db: &Database<NoWriteMap>, value: &[u8]) {
        let txn = db.begin_rw_txn().unwrap();
        let table = txn.create_table(None, TableFlags::empty()).unwrap();
        txn.put(&table, b"marker", value, WriteFlags::empty())
            .unwrap();
        txn.commit().unwrap();
    }

    fn read_marker(db: &Database<NoWriteMap>) -> Vec<u8> {
        let txn = db.begin_ro_txn().unwrap();
        let table = txn.open_table(None).unwrap();
        txn.get(&table, b"marker").unwrap().unwrap()
    }

    #[test]
    fn database_page_sizes_survive_reopen() {
        for page_size in [4096, 16384, 65536] {
            let directory = tempfile::tempdir().unwrap();
            let mut initial = options(MAP_LIMITS[0] as isize);
            initial.page_size = Some(PageSize::Set(page_size));
            let db = Database::open_with_options(directory.path(), initial).unwrap();
            write_marker(&db, b"existing database");
            drop(db);

            let store = super::super::MdbxStore::open(directory.path()).unwrap();
            assert_eq!(store.db.stat().unwrap().page_size(), page_size as u32);
            assert_eq!(read_marker(&store.db), b"existing database");
            write_marker(&store.db, b"reopened database");
            drop(store);

            let db = Database::open_with_options(directory.path(), options(MAP_LIMITS[0] as isize))
                .unwrap();
            assert_eq!(read_marker(&db), b"reopened database");
            assert_eq!(db.stat().unwrap().page_size(), page_size as u32);
        }
    }

    #[test]
    fn unrelated_open_errors_are_preserved() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("mdbx.dat"), [0xA5; 65536]).unwrap();
        assert!(matches!(
            open(directory.path()),
            Err(libmdbx::Error::Invalid)
        ));
        assert!(!address_space_exhausted(&libmdbx::Error::Corrupted));
        assert!(!address_space_exhausted(&libmdbx::Error::MapFull));
        assert!(!address_space_exhausted(&libmdbx::Error::Access));
    }

    // Run the real open path in a subprocess so the address-space restriction
    // cannot affect other tests or the test harness. 512 GiB reproduces the
    // mapping constraint of a 39-bit ARM64 kernel without allocating RAM.
    #[test]
    #[cfg(target_os = "linux")]
    fn reopens_existing_database_with_39_bit_address_space() {
        use std::{os::unix::process::CommandExt, process::Command};

        let directory = tempfile::tempdir().unwrap();
        for page_size in [4096, 16384] {
            let path = directory.path().join(page_size.to_string());
            std::fs::create_dir(&path).unwrap();
            let mut initial = options(MAP_LIMITS[0] as isize);
            initial.page_size = Some(PageSize::Set(page_size));
            let db = Database::open_with_options(&path, initial).unwrap();
            write_marker(&db, b"before address-space restriction");
            drop(db);
        }

        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "storage::mdbx_store::geometry::tests::limited_address_space_child",
                "--nocapture",
            ])
            .env("NOID_MDBX_GEOMETRY_TEST_PATH", directory.path());
        // SAFETY: the libc resource-limit calls do not allocate or acquire
        // Rust locks. Only the child's soft address-space limit changes.
        unsafe {
            child.pre_exec(|| {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_AS, &mut limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_max.min(1 << 39);
                if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let result = child.output().unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );

        // Reopen with the previous fixed geometry to check compatibility in
        // both directions after the smaller mapping has committed writes.
        for page_size in [4096, 16384] {
            let db = Database::open_with_options(
                directory.path().join(page_size.to_string()),
                options(MAP_LIMITS[0] as isize),
            )
            .unwrap();
            assert_eq!(read_marker(&db), b"after address-space restriction");
            assert_eq!(db.stat().unwrap().page_size(), page_size as u32);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn limited_address_space_child() {
        let Some(directory) = std::env::var_os("NOID_MDBX_GEOMETRY_TEST_PATH") else {
            return;
        };
        let directory = Path::new(&directory);
        for page_size in [4096, 16384] {
            let path = directory.join(page_size.to_string());
            // Confirm the original fixed geometry fails on this process.
            let error =
                Database::<NoWriteMap>::open_with_options(&path, options(MAP_LIMITS[0] as isize))
                    .unwrap_err();
            assert!(address_space_exhausted(&error), "{error}");

            let store = super::super::MdbxStore::open(&path).unwrap();
            assert_eq!(store.db.info().unwrap().map_size() as u64, MAP_LIMITS[1]);
            assert_eq!(store.db.stat().unwrap().page_size(), page_size as u32);
            assert_eq!(read_marker(&store.db), b"before address-space restriction");
            write_marker(&store.db, b"after address-space restriction");
        }

        let fresh = directory.join("fresh");
        std::fs::create_dir(&fresh).unwrap();
        let store = super::super::MdbxStore::open(&fresh).unwrap();
        assert_eq!(store.db.info().unwrap().map_size() as u64, MAP_LIMITS[1]);
        write_marker(&store.db, b"fresh database");
        drop(store);
        let store = super::super::MdbxStore::open(&fresh).unwrap();
        assert_eq!(read_marker(&store.db), b"fresh database");
    }
}
