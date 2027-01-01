//! Single-source declarative symbol tables for every exported kernel C-ABI
//! symbol (`__ksymtab`).
//!
//! Each group macro accepts three modes:
//! - `@extern_imports`: invoked by `modules/hk_mod/` to emit
//!   `unsafe extern "C" { pub fn ...; }`.
//! - `@verify_exports(module::path)`: invoked by `kernel/module/abi_check.rs`
//!   to emit compile-time function-pointer type assertions
//!   (`const _: [unsafe] extern "C" fn(...) -> ... = module::path::hk_foo;`),
//!   verifying exact argument types, pointer constness, return type, and
//!   `unsafe`ness against every kernel implementation.
//! - `@count`: evaluates to the number of symbols in the group (`usize`).

#[doc(hidden)]
#[macro_export]
macro_rules! __hk_syms_check_one {
    (safe, $path:path, ($($ty:ty),*)) => {
        const _: extern "C" fn($($ty),*) = $path;
    };
    (safe, $path:path, ($($ty:ty),*) -> $ret:ty) => {
        const _: extern "C" fn($($ty),*) -> $ret = $path;
    };
    (unsafe, $path:path, ($($ty:ty),*)) => {
        const _: unsafe extern "C" fn($($ty),*) = $path;
    };
    (unsafe, $path:path, ($($ty:ty),*) -> $ret:ty) => {
        const _: unsafe extern "C" fn($($ty),*) -> $ret = $path;
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hk_syms_expand {
    (
        @extern_imports;
        $(
            $safety:ident fn $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) $(-> $ret:ty)?;
        )*
    ) => {
        unsafe extern "C" {
            $(
                pub fn $name($($arg: $ty),*) $(-> $ret)?;
            )*
        }
    };

    (
        @verify_exports ($($prefix:tt)+);
        $(
            $safety:ident fn $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) $(-> $ret:ty)?;
        )*
    ) => {
        const _: () = {
            use $($prefix)+ as __hk_sym_mod;
            $(
                $crate::__hk_syms_check_one!($safety, __hk_sym_mod::$name, ($($ty),*) $(-> $ret)?);
            )*
        };
    };

    (
        @count;
        $(
            $safety:ident fn $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) $(-> $ret:ty)?;
        )*
    ) => {
        0usize $(+ { let _ = stringify!($name); 1usize })*
    };
}

/// Exported kernel symbols from `kernel/module/exports/mod.rs` (1 symbol).
#[macro_export]
macro_rules! hk_syms_module_layout {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn module_layout(_mod_hdr: *const $crate::module::ThisModule, _ver: *const $crate::module::ModVersionInfo, _sym: *const $crate::module::KernelSymbol);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/mod.rs` (6 symbols).
#[macro_export]
macro_rules! hk_syms_core {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_kmalloc(size: usize, align: usize) -> *mut u8;
            safe fn hk_kzalloc(size: usize, align: usize) -> *mut u8;
            unsafe fn hk_kfree(ptr: *mut u8, size: usize, align: usize);
            unsafe fn hk_krealloc(ptr: *mut u8, old_size: usize, align: usize, new_size: usize) -> *mut u8;
            unsafe fn hk_printk(msg: *const u8, len: usize);
            unsafe fn hk_module_panic(msg: *const u8, len: usize) -> !;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/mod.rs` (5 symbols).
#[macro_export]
macro_rules! hk_syms_firmware {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_request_firmware(name: *const u8, name_len: usize, err_out: *mut i32) -> *mut $crate::drv::HkFirmware;
            unsafe fn hk_firmware_request_nowarn(name: *const u8, name_len: usize, err_out: *mut i32) -> *mut $crate::drv::HkFirmware;
            unsafe fn hk_firmware_data(fw: *const $crate::drv::HkFirmware) -> *const u8;
            unsafe fn hk_firmware_size(fw: *const $crate::drv::HkFirmware) -> usize;
            unsafe fn hk_release_firmware(fw: *mut $crate::drv::HkFirmware);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/bdev.rs` (41 symbols).
#[macro_export]
macro_rules! hk_syms_blk_fs {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_bdev_size(bdev: *const $crate::fs::HkBdev) -> u64;
            unsafe fn hk_bdev_logical_block_size(bdev: *const $crate::fs::HkBdev) -> u32;
            unsafe fn hk_bdev_is_ro(bdev: *const $crate::fs::HkBdev) -> bool;
            unsafe fn hk_bdev_issue_flush(bdev: *const $crate::fs::HkBdev) -> i32;
            unsafe fn hk_bdev_sync(bdev: *const $crate::fs::HkBdev) -> i32;
            unsafe fn hk_sb_min_blocksize(sb: *const $crate::fs::HkSb, size: u32) -> u32;
            unsafe fn hk_sb_set_blocksize(sb: *const $crate::fs::HkSb, size: u32) -> u32;
            unsafe fn hk_sb_bread(sb: *const $crate::fs::HkSb, block: u64, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_sb_getblk(sb: *const $crate::fs::HkSb, block: u64, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_bread(sb: *const $crate::fs::HkSb, block: u64, size: u32, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_getblk(sb: *const $crate::fs::HkSb, block: u64, size: u32, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_bread_raw(bdev: *const $crate::fs::HkBdev, block: u64, size: u32, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_getblk_raw(bdev: *const $crate::fs::HkBdev, block: u64, size: u32, err_out: *mut i32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_find_get_block(bdev: *const $crate::fs::HkBdev, block: u64, size: u32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_find_get_block_nonatomic(bdev: *const $crate::fs::HkBdev, block: u64, size: u32) -> *mut $crate::fs::HkBh;
            unsafe fn hk_bdev_breadahead(bdev: *const $crate::fs::HkBdev, block: u64, size: u32);
            unsafe fn hk_bh_lock(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_unlock(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_get(bh: *const $crate::fs::HkBh) -> *mut $crate::fs::HkBh;
            unsafe fn hk_brelse(bh: *mut $crate::fs::HkBh);
            unsafe fn hk_bforget(bh: *mut $crate::fs::HkBh);
            unsafe fn hk_bh_read(bh: *const $crate::fs::HkBh, off: usize, dst: *mut u8, len: usize);
            unsafe fn hk_bh_write(bh: *const $crate::fs::HkBh, off: usize, src: *const u8, len: usize);
            unsafe fn hk_bh_zero(bh: *const $crate::fs::HkBh, off: usize, len: usize);
            unsafe fn hk_bh_blocknr(bh: *const $crate::fs::HkBh) -> u64;
            unsafe fn hk_bh_size(bh: *const $crate::fs::HkBh) -> usize;
            unsafe fn hk_map_bh_size(bh: *const $crate::fs::HkMapBh) -> usize;
            unsafe fn hk_map_bh_set_size(bh: *const $crate::fs::HkMapBh, size: usize);
            unsafe fn hk_bh_set_uptodate(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_uptodate(bh: *const $crate::fs::HkBh) -> bool;
            unsafe fn hk_bh_write_io_error(bh: *const $crate::fs::HkBh) -> bool;
            unsafe fn hk_bh_mark_dirty(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_sync_dirty(bh: *const $crate::fs::HkBh) -> i32;
            unsafe fn hk_bh_write_dirty(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_wait(bh: *const $crate::fs::HkBh);
            unsafe fn hk_bh_map(bh: *const $crate::fs::HkMapBh, sb: *const $crate::fs::HkSb, block: u64, is_new: bool) -> i32;
            unsafe fn hk_inode_mmb_dirty(inode: *const $crate::fs::HkInode, bh: *const $crate::fs::HkBh) -> i32;
            unsafe fn hk_inode_mmb_sync(inode: *const $crate::fs::HkInode) -> i32;
            unsafe fn hk_inode_mmb_invalidate(inode: *const $crate::fs::HkInode);
            unsafe fn hk_clean_bdev_aliases(sb: *const $crate::fs::HkSb, block: u64, len: u64);
            unsafe fn hk_blk_plug_run(cb: extern "C" fn(*mut core::ffi::c_void) -> i32, ctx: *mut core::ffi::c_void, ) -> i32;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/fs.rs` (75 symbols).
#[macro_export]
macro_rules! hk_syms_fs {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_register_fs(owner: *const $crate::drv::HkModWeak, ops: *const $crate::fs::HkFsOps) -> *mut $crate::fs::HkFsHandle;
            unsafe fn hk_unregister_fs(handle: *mut $crate::fs::HkFsHandle) -> i32;
            unsafe fn hk_sb_set_fs_info(sb: *const $crate::fs::HkSb, data: *mut core::ffi::c_void, drop_fn: Option<extern "C" fn(*mut core::ffi::c_void)>) -> i32;
            unsafe fn hk_sb_fs_info(sb: *const $crate::fs::HkSb) -> *mut core::ffi::c_void;
            unsafe fn hk_sb_source(sb: *const $crate::fs::HkSb, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_sb_bdev(sb: *const $crate::fs::HkSb) -> *const $crate::fs::HkBdev;
            unsafe fn hk_sb_set_root(sb: *const $crate::fs::HkSb, root_inode: *mut $crate::fs::HkInode) -> i32;
            unsafe fn hk_sb_alloc_ino(sb: *const $crate::fs::HkSb) -> u64;
            unsafe fn hk_sb_blocksize(sb: *const $crate::fs::HkSb) -> u32;
            unsafe fn hk_sb_blocksize_bits(sb: *const $crate::fs::HkSb) -> u8;
            unsafe fn hk_sb_set_maxbytes(sb: *const $crate::fs::HkSb, maxbytes: u64);
            unsafe fn hk_sb_set_sync_flags(sb: *const $crate::fs::HkSb, sync: bool, dirsync: bool);
            unsafe fn hk_sb_is_rdonly(sb: *const $crate::fs::HkSb) -> bool;
            unsafe fn hk_sb_flags(sb: *const $crate::fs::HkSb) -> u32;
            unsafe fn hk_sb_sync_filesystem(sb: *const $crate::fs::HkSb) -> i32;
            unsafe fn hk_sb_flag_word(word: *const u8, len: usize) -> bool;
            unsafe fn hk_inode_new(sb: *const $crate::fs::HkSb, ino: u64, mode: u16, uid: u32, gid: u32, size: u64, rdev: u64, generation: u32, mtime: $crate::fs::HkTimespec, data: *mut core::ffi::c_void, drop_fn: Option<extern "C" fn(*mut core::ffi::c_void)>, has_aops: bool, has_mmb: bool) -> *mut $crate::fs::HkInode;
            unsafe fn hk_inode_ref(inode: *const $crate::fs::HkInode) -> *mut $crate::fs::HkInode;
            unsafe fn hk_inode_put(inode: *mut $crate::fs::HkInode);
            unsafe fn hk_inode_data(inode: *const $crate::fs::HkInode) -> *mut core::ffi::c_void;
            unsafe fn hk_inode_sb(inode: *const $crate::fs::HkInode) -> *const $crate::fs::HkSb;
            unsafe fn hk_inode_ino(inode: *const $crate::fs::HkInode) -> u64;
            unsafe fn hk_inode_mode(inode: *const $crate::fs::HkInode) -> u16;
            unsafe fn hk_inode_set_mode_perm(inode: *const $crate::fs::HkInode, perm: u16);
            unsafe fn hk_inode_uid(inode: *const $crate::fs::HkInode) -> u32;
            unsafe fn hk_inode_gid(inode: *const $crate::fs::HkInode) -> u32;
            unsafe fn hk_inode_set_uid_gid(inode: *const $crate::fs::HkInode, uid: u32, gid: u32);
            unsafe fn hk_inode_size(inode: *const $crate::fs::HkInode) -> u64;
            unsafe fn hk_inode_set_size(inode: *const $crate::fs::HkInode, size: u64);
            unsafe fn hk_inode_nlink(inode: *const $crate::fs::HkInode) -> u32;
            unsafe fn hk_inode_set_nlink(inode: *const $crate::fs::HkInode, n: u32);
            unsafe fn hk_inode_inc_nlink(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_dec_nlink(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_blkbits(inode: *const $crate::fs::HkInode) -> u32;
            unsafe fn hk_inode_rdev(inode: *const $crate::fs::HkInode) -> u64;
            unsafe fn hk_inode_gen(inode: *const $crate::fs::HkInode) -> u32;
            unsafe fn hk_inode_iversion(inode: *const $crate::fs::HkInode) -> u64;
            unsafe fn hk_inode_inc_iversion(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_times(inode: *const $crate::fs::HkInode, atime: *mut $crate::fs::HkTimespec, mtime: *mut $crate::fs::HkTimespec, ctime: *mut $crate::fs::HkTimespec);
            unsafe fn hk_inode_set_times_raw(inode: *const $crate::fs::HkInode, has_a: bool, a: $crate::fs::HkTimespec, has_m: bool, m: $crate::fs::HkTimespec, has_c: bool, c: $crate::fs::HkTimespec);
            unsafe fn hk_inode_is_sync(inode: *const $crate::fs::HkInode) -> bool;
            unsafe fn hk_inode_is_dirsync(inode: *const $crate::fs::HkInode) -> bool;
            unsafe fn hk_inode_remove_privs(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_dio_wait(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_mark_dirty(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_mark_dirty_sync(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_set_metadata_writeback(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_sync_metadata(inode: *const $crate::fs::HkInode, wait: bool) -> i32;
            unsafe fn hk_inode_write_now(inode: *const $crate::fs::HkInode, wait: bool) -> i32;
            unsafe fn hk_inode_truncate_pagecache(inode: *const $crate::fs::HkInode, new_size: u64);
            unsafe fn hk_inode_truncate_setsize(inode: *const $crate::fs::HkInode, new_size: u64);
            unsafe fn hk_inode_balance_dirty_pages(inode: *const $crate::fs::HkInode);
            unsafe fn hk_inode_filemap_write_and_wait_range(inode: *const $crate::fs::HkInode, start: u64, end: u64) -> i32;
            unsafe fn hk_inode_cont_expand(inode: *const $crate::fs::HkInode, size: u64) -> i32;
            unsafe fn hk_inode_block_truncate_page(inode: *const $crate::fs::HkInode, from: u64) -> i32;
            unsafe fn hk_icache_lookup(sb: *const $crate::fs::HkSb, hashval: u64, test_cb: extern "C" fn(*const $crate::fs::HkInode, *mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, ) -> *mut $crate::fs::HkInode;
            unsafe fn hk_icache_lookup_ino(sb: *const $crate::fs::HkSb, ino: u64) -> *mut $crate::fs::HkInode;
            unsafe fn hk_icache_insert(inode: *const $crate::fs::HkInode, hashval: u64);
            unsafe fn hk_icache_iget5(sb: *const $crate::fs::HkSb, hashval: u64, test_cb: extern "C" fn(*const $crate::fs::HkInode, *mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, candidate: *mut $crate::fs::HkInode, ) -> *mut $crate::fs::HkInode;
            unsafe fn hk_icache_remove(inode: *const $crate::fs::HkInode);
            unsafe fn hk_icache_rehash(inode: *const $crate::fs::HkInode, hashval: u64);
            unsafe fn hk_dentry_d_time(dentry: *const $crate::fs::HkDentry) -> u64;
            unsafe fn hk_dentry_set_d_time(dentry: *const $crate::fs::HkDentry, t: u64);
            unsafe fn hk_dentry_inode(dentry: *const $crate::fs::HkDentry) -> *mut $crate::fs::HkInode;
            unsafe fn hk_file_inode(file: *const $crate::fs::HkFile) -> *const $crate::fs::HkInode;
            unsafe fn hk_dir_pos(ctx: *const $crate::fs::HkDirCtx) -> u64;
            unsafe fn hk_dir_set_pos(ctx: *mut $crate::fs::HkDirCtx, pos: u64);
            unsafe fn hk_dir_emit(ctx: *mut $crate::fs::HkDirCtx, pos: u64, ino: u64, ftype: u8, name: *const u8, len: usize) -> bool;
            unsafe fn hk_name_hash_nocase(name: *const u8, len: usize) -> u64;
            unsafe fn hk_simple_fsync_noflush(file: *const $crate::fs::HkFile, start: u64, end: u64, datasync: bool) -> i32;
            unsafe fn hk_rcu_inode_ino(inode: *const $crate::fs::HkRcuInode) -> u64;
            unsafe fn hk_rcu_inode_mode(inode: *const $crate::fs::HkRcuInode) -> u16;
            unsafe fn hk_rcu_inode_uid(inode: *const $crate::fs::HkRcuInode) -> u32;
            unsafe fn hk_rcu_inode_gid(inode: *const $crate::fs::HkRcuInode) -> u32;
            unsafe fn hk_rcu_inode_iversion(inode: *const $crate::fs::HkRcuInode) -> u64;
            unsafe fn hk_rcu_inode_rdev(inode: *const $crate::fs::HkRcuInode) -> u64;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/mod.rs` (21 symbols).
#[macro_export]
macro_rules! hk_syms_drv_core {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_this_module_weak() -> *mut $crate::drv::HkModWeak;
            unsafe fn hk_module_weak_clone(w: *const $crate::drv::HkModWeak) -> *mut $crate::drv::HkModWeak;
            unsafe fn hk_module_weak_free(w: *mut $crate::drv::HkModWeak);
            unsafe fn hk_module_try_get(w: *const $crate::drv::HkModWeak) -> *mut $crate::drv::HkModRef;
            unsafe fn hk_module_put(r: *mut $crate::drv::HkModRef);
            unsafe fn hk_modparam_get(modname: *const u8, modname_len: usize, param: *const u8, param_len: usize, buf: *mut u8, cap: usize, found_out: *mut bool) -> usize;
            safe fn hk_num_online_cpus() -> u32;
            safe fn hk_group_cpus_first_cpu(group: u32, nr_cpus: u32, nr_groups: u32) -> u32;
            unsafe fn hk_get_random_bytes(buf: *mut u8, len: usize);
            unsafe fn hk_with_gfp_atomic(cb: unsafe extern "C" fn(*mut core::ffi::c_void) -> isize, ctx: *mut core::ffi::c_void, ) -> isize;
            unsafe fn hk_with_memalloc_noio(cb: unsafe extern "C" fn(*mut core::ffi::c_void) -> isize, ctx: *mut core::ffi::c_void, ) -> isize;
            safe fn hk_ida_new() -> *mut $crate::drv::HkIda;
            unsafe fn hk_ida_alloc(ida: *const $crate::drv::HkIda) -> u32;
            unsafe fn hk_ida_free_id(ida: *const $crate::drv::HkIda, id: u32);
            unsafe fn hk_ida_destroy(ida: *mut $crate::drv::HkIda);
            unsafe fn hk_copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> i32;
            unsafe fn hk_copy_to_user(user_dst: u64, src: *const u8, len: usize) -> i32;
            unsafe fn hk_trace_register_system(name: *const u8, name_len: usize, event_names: *const *const u8, event_lens: *const usize, event_count: usize, events_out: *mut *const $crate::drv::HkTraceEvent) -> *mut $crate::drv::HkTraceSystem;
            unsafe fn hk_trace_unregister_system(sys: *mut $crate::drv::HkTraceSystem);
            unsafe fn hk_trace_event_enabled(ev: *const $crate::drv::HkTraceEvent) -> bool;
            unsafe fn hk_trace_emit(ev: *const $crate::drv::HkTraceEvent, msg: *const u8, len: usize);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/sync.rs` (35 symbols).
#[macro_export]
macro_rules! hk_syms_drv_sync {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_sleep_mutex_new(class_key: u64) -> *mut $crate::drv::HkSleepMutex;
            unsafe fn hk_sleep_mutex_lock(m: *mut $crate::drv::HkSleepMutex);
            unsafe fn hk_sleep_mutex_unlock(m: *mut $crate::drv::HkSleepMutex);
            unsafe fn hk_sleep_mutex_free(m: *mut $crate::drv::HkSleepMutex);
            safe fn hk_spin_lock_new(class_key: u64) -> *mut $crate::drv::HkSpinLock;
            unsafe fn hk_spin_lock_acquire(l: *mut $crate::drv::HkSpinLock);
            unsafe fn hk_spin_lock_release(l: *mut $crate::drv::HkSpinLock);
            unsafe fn hk_spin_lock_free(l: *mut $crate::drv::HkSpinLock);
            safe fn hk_irq_lock_new(class_key: u64) -> *mut $crate::drv::HkIrqSpinLock;
            unsafe fn hk_irq_lock_acquire(l: *mut $crate::drv::HkIrqSpinLock) -> u64;
            unsafe fn hk_irq_lock_release(l: *mut $crate::drv::HkIrqSpinLock, irq_flags: u64);
            unsafe fn hk_irq_lock_free(l: *mut $crate::drv::HkIrqSpinLock);
            safe fn hk_rwsem_new(class_key: u64) -> *mut $crate::drv::HkRwSem;
            unsafe fn hk_rwsem_down_read(r: *mut $crate::drv::HkRwSem);
            unsafe fn hk_rwsem_up_read(r: *mut $crate::drv::HkRwSem);
            unsafe fn hk_rwsem_down_write(r: *mut $crate::drv::HkRwSem);
            unsafe fn hk_rwsem_up_write(r: *mut $crate::drv::HkRwSem);
            unsafe fn hk_rwsem_free(r: *mut $crate::drv::HkRwSem);
            safe fn hk_wq_new() -> *mut $crate::drv::HkWaitQueue;
            unsafe fn hk_wq_wake_one(wq: *const $crate::drv::HkWaitQueue);
            unsafe fn hk_wq_wake_all(wq: *const $crate::drv::HkWaitQueue);
            unsafe fn hk_wq_wait_event(wq: *const $crate::drv::HkWaitQueue, pred: unsafe extern "C" fn(*mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, );
            unsafe fn hk_wq_wait_event_interruptible(wq: *const $crate::drv::HkWaitQueue, pred: unsafe extern "C" fn(*mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, ) -> i32;
            unsafe fn hk_wq_wait_event_timeout_ms(wq: *const $crate::drv::HkWaitQueue, pred: unsafe extern "C" fn(*mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, timeout_ms: u64, ) -> bool;
            unsafe fn hk_poll_wait(pt: *mut $crate::drv::HkPollTable, wq: *const $crate::drv::HkWaitQueue);
            unsafe fn hk_wq_free(wq: *mut $crate::drv::HkWaitQueue);
            safe fn hk_comp_new() -> *mut $crate::drv::HkCompletion;
            unsafe fn hk_comp_complete(c: *const $crate::drv::HkCompletion);
            unsafe fn hk_comp_complete_all(c: *const $crate::drv::HkCompletion);
            unsafe fn hk_comp_reinit(c: *const $crate::drv::HkCompletion);
            unsafe fn hk_comp_wait(c: *const $crate::drv::HkCompletion);
            unsafe fn hk_comp_wait_timeout_ms(c: *const $crate::drv::HkCompletion, timeout_ms: u64) -> bool;
            unsafe fn hk_comp_is_done(c: *const $crate::drv::HkCompletion) -> bool;
            unsafe fn hk_comp_free(c: *mut $crate::drv::HkCompletion);
            safe fn hk_might_sleep();
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/task.rs` (17 symbols).
#[macro_export]
macro_rules! hk_syms_drv_task {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_cond_resched();
            safe fn hk_current_fsuid() -> u32;
            safe fn hk_current_fsgid() -> u32;
            safe fn hk_current_umask() -> u16;
            safe fn hk_capable(cap: u32) -> bool;
            unsafe fn hk_workqueue_create(name: *const u8, name_len: usize, flags: u32) -> *mut $crate::drv::HkWorkqueue;
            unsafe fn hk_workqueue_flush(wq: *mut $crate::drv::HkWorkqueue);
            unsafe fn hk_workqueue_destroy(wq: *mut $crate::drv::HkWorkqueue);
            unsafe fn hk_work_new(func: unsafe extern "C" fn(*mut core::ffi::c_void), ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>) -> *mut $crate::drv::HkWork;
            unsafe fn hk_work_queue(wq: *mut $crate::drv::HkWorkqueue, work: *const $crate::drv::HkWork) -> bool;
            unsafe fn hk_work_flush(work: *const $crate::drv::HkWork) -> bool;
            unsafe fn hk_work_free(work: *mut $crate::drv::HkWork);
            unsafe fn hk_delayed_work_new(func: unsafe extern "C" fn(*mut core::ffi::c_void), ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>) -> *mut $crate::drv::HkDelayedWork;
            unsafe fn hk_delayed_work_mod_ms(wq: *mut $crate::drv::HkWorkqueue, dw: *const $crate::drv::HkDelayedWork, delay_ms: u64) -> bool;
            unsafe fn hk_delayed_work_cancel(wq: *mut $crate::drv::HkWorkqueue, dw: *const $crate::drv::HkDelayedWork) -> bool;
            unsafe fn hk_delayed_work_cancel_sync(wq: *mut $crate::drv::HkWorkqueue, dw: *const $crate::drv::HkDelayedWork) -> bool;
            unsafe fn hk_delayed_work_free(dw: *mut $crate::drv::HkDelayedWork);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/time.rs` (9 symbols).
#[macro_export]
macro_rules! hk_syms_drv_time {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_current_time() -> $crate::drv::HkTimespec;
            unsafe fn hk_timer_new(func: unsafe extern "C" fn(*mut core::ffi::c_void), ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>, hard: bool) -> *mut $crate::drv::HkTimer;
            unsafe fn hk_timer_mod_ms(t: *const $crate::drv::HkTimer, delay_ms: u64) -> bool;
            unsafe fn hk_timer_del_sync(t: *const $crate::drv::HkTimer) -> bool;
            unsafe fn hk_timer_free(t: *mut $crate::drv::HkTimer);
            safe fn hk_monotonic_ns() -> u64;
            safe fn hk_mdelay(ms: u64);
            safe fn hk_msleep(ms: u64);
            safe fn hk_udelay(us: u64);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/dev.rs` (32 symbols).
#[macro_export]
macro_rules! hk_syms_drv_dev {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_uevent_add(env: *mut $crate::drv::HkUeventEnv, kv: *const u8, len: usize);
            unsafe fn hk_bus_register(name: *const u8, name_len: usize, owner: *const $crate::drv::HkModWeak, ops: *const $crate::drv::HkBusOps) -> *mut $crate::drv::HkBus;
            unsafe fn hk_bus_unregister(bus: *mut $crate::drv::HkBus);
            unsafe fn hk_bus_for_each_dev(bus: *const $crate::drv::HkBus, cb: unsafe extern "C" fn(*const $crate::drv::HkDevice, *mut core::ffi::c_void) -> bool, ctx: *mut core::ffi::c_void, );
            unsafe fn hk_class_register(name: *const u8, name_len: usize, owner: *const $crate::drv::HkModWeak, ops: *const $crate::drv::HkClassOps) -> *mut $crate::drv::HkClass;
            unsafe fn hk_class_unregister(cls: *mut $crate::drv::HkClass);
            unsafe fn hk_driver_register(name: *const u8, name_len: usize, bus: *const $crate::drv::HkBus, mod_name: *const u8, mod_name_len: usize, owner: *const $crate::drv::HkModWeak, ops: *const $crate::drv::HkDriverOps) -> *mut $crate::drv::HkDriver;
            unsafe fn hk_driver_unregister(drv: *mut $crate::drv::HkDriver);
            unsafe fn hk_driver_ctx(drv: *const $crate::drv::HkDriver) -> *mut core::ffi::c_void;
            unsafe fn hk_driver_name(drv: *const $crate::drv::HkDriver, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_driver_attach(drv: *const $crate::drv::HkDriver);
            unsafe fn hk_driver_probe_device(drv: *const $crate::drv::HkDriver, dev: *const $crate::drv::HkDevice) -> i32;
            unsafe fn hk_device_create(args: *const $crate::drv::HkDeviceCreateArgs, err_out: *mut i32) -> *mut $crate::drv::HkDevice;
            unsafe fn hk_device_get(dev: *const $crate::drv::HkDevice) -> *mut $crate::drv::HkDevice;
            unsafe fn hk_device_put(dev: *mut $crate::drv::HkDevice);
            unsafe fn hk_device_del(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_device_data(dev: *const $crate::drv::HkDevice) -> *mut core::ffi::c_void;
            unsafe fn hk_device_drvdata(dev: *const $crate::drv::HkDevice) -> *mut core::ffi::c_void;
            unsafe fn hk_device_parent(dev: *const $crate::drv::HkDevice) -> *mut $crate::drv::HkDevice;
            unsafe fn hk_device_driver(dev: *const $crate::drv::HkDevice) -> *const $crate::drv::HkDriver;
            unsafe fn hk_device_name(dev: *const $crate::drv::HkDevice, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_device_attach(dev: *const $crate::drv::HkDevice) -> bool;
            unsafe fn hk_device_release_driver(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_sysbuf_write(out: *mut $crate::drv::HkSysBuf, data: *const u8, len: usize);
            unsafe fn hk_dev_create_file(dev: *const $crate::drv::HkDevice, name: *const u8, name_len: usize, mode: u16, ops: *const $crate::drv::HkAttrOps) -> i32;
            unsafe fn hk_dev_create_bin(dev: *const $crate::drv::HkDevice, name: *const u8, name_len: usize, mode: u16, ops: *const $crate::drv::HkBinAttrOps) -> i32;
            unsafe fn hk_dev_create_link(dev: *const $crate::drv::HkDevice, name: *const u8, name_len: usize, target: *const $crate::drv::HkDevice) -> i32;
            unsafe fn hk_dev_remove_child(dev: *const $crate::drv::HkDevice, name: *const u8, name_len: usize);
            unsafe fn hk_dev_break_active_protection(dev: *const $crate::drv::HkDevice, attr_name: *const u8, name_len: usize) -> *mut $crate::drv::HkActiveBreak;
            unsafe fn hk_active_break_drop(guard: *mut $crate::drv::HkActiveBreak);
            unsafe fn hk_knode_create_file(dir: *const $crate::drv::HkKNode, name: *const u8, name_len: usize, mode: u16, ops: *const $crate::drv::HkAttrOps) -> i32;
            unsafe fn hk_bus_hex_fields(data: *const u8, len: usize, out: *mut u32, max: usize) -> usize;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/pci.rs` (27 symbols).
#[macro_export]
macro_rules! hk_syms_drv_pci {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_pci_driver_register(name: *const u8, name_len: usize, mod_name: *const u8, mod_name_len: usize, ids: *const $crate::drv::HkPciId, id_count: usize, owner: *const $crate::drv::HkModWeak, ops: *const $crate::drv::HkDriverOps) -> *mut $crate::drv::HkDriver;
            unsafe fn hk_pci_driver_unregister(drv: *mut $crate::drv::HkDriver);
            unsafe fn hk_pci_bar_addr(dev: *const $crate::drv::HkDevice, bar: u32, addr_out: *mut u64) -> bool;
            unsafe fn hk_pci_bar_size(dev: *const $crate::drv::HkDevice, bar: u32) -> u64;
            unsafe fn hk_pci_bar_is_mmio(dev: *const $crate::drv::HkDevice, bar: u32) -> bool;
            unsafe fn hk_pci_enable_mem(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_pci_enable_bus_master(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_pci_disable_device(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_pci_set_power_d3hot(dev: *const $crate::drv::HkDevice);
            unsafe fn hk_pci_vendor_id(dev: *const $crate::drv::HkDevice) -> u16;
            unsafe fn hk_pci_device_id(dev: *const $crate::drv::HkDevice) -> u16;
            unsafe fn hk_pci_bus_id(dev: *const $crate::drv::HkDevice, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_pci_cfg_read32(dev: *const $crate::drv::HkDevice, off: u8) -> u32;
            unsafe fn hk_pci_cfg_write32(dev: *const $crate::drv::HkDevice, off: u8, val: u32);
            unsafe fn hk_pci_request_irq(dev: *const $crate::drv::HkDevice, handler: unsafe extern "C" fn(u32, *mut core::ffi::c_void) -> i32, ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>, err_out: *mut i32, ) -> *mut $crate::drv::HkIrqHandle;
            unsafe fn hk_pci_cfg_read8(dev: *const $crate::drv::HkDevice, off: u8) -> u8;
            unsafe fn hk_pci_cfg_read16(dev: *const $crate::drv::HkDevice, off: u8) -> u16;
            unsafe fn hk_pci_cfg_write16(dev: *const $crate::drv::HkDevice, off: u8, val: u16);
            unsafe fn hk_pci_cap_next(dev: *const $crate::drv::HkDevice, prev_pos: u8, cap_id_out: *mut u8) -> u8;
            unsafe fn hk_pci_irq_num(handle: *const $crate::drv::HkIrqHandle) -> u32;
            unsafe fn hk_pci_alloc_irq_vectors(dev: *const $crate::drv::HkDevice, min_vecs: u32, max_vecs: u32, flags: u32, cpus: *const u32, nr_cpus: usize, err_out: *mut i32) -> *mut $crate::drv::HkPciIrqVectors;
            unsafe fn hk_pci_irq_vectors_len(vecs: *const $crate::drv::HkPciIrqVectors) -> usize;
            unsafe fn hk_pci_irq_vectors_mode(vecs: *const $crate::drv::HkPciIrqVectors) -> u32;
            unsafe fn hk_pci_irq_vector(vecs: *const $crate::drv::HkPciIrqVectors, index: usize) -> i32;
            unsafe fn hk_pci_irq_vectors_request(vecs: *const $crate::drv::HkPciIrqVectors, index: usize, handler: unsafe extern "C" fn(u32, *mut core::ffi::c_void) -> i32, ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>, err_out: *mut i32, ) -> *mut $crate::drv::HkPciIrqHandler;
            unsafe fn hk_pci_irq_vectors_free_handler(handle: *mut $crate::drv::HkPciIrqHandler);
            unsafe fn hk_pci_free_irq_vectors(vecs: *mut $crate::drv::HkPciIrqVectors);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/dma.rs` (13 symbols).
#[macro_export]
macro_rules! hk_syms_drv_dma {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_dma_alloc_coherent(dma_mask: u64, size: usize, align: usize, gfp_atomic: bool, dma_addr_out: *mut u64) -> *mut u8;
            unsafe fn hk_dma_free_coherent(cpu_addr: *mut u8, dma_addr: u64, size: usize);
            safe fn hk_dma_alloc_frame(gfp_atomic: bool) -> u64;
            unsafe fn hk_dma_free_frame(phys: u64);
            safe fn hk_phys_to_virt(phys: u64) -> *mut u8;
            safe fn hk_virt_to_phys(virt: *const u8) -> u64;
            unsafe fn hk_dma_sync_for_cpu(dma_addr: u64, size: usize, dir: u32);
            unsafe fn hk_dma_sync_for_device(dma_addr: u64, size: usize, dir: u32);
            unsafe fn hk_dma_map_single(dma_mask: u64, cpu_addr: *const u8, size: usize, dir: u32) -> u64;
            unsafe fn hk_dma_unmap_single(dma_addr: u64, size: usize, dir: u32);
            safe fn hk_dma_max_mapping_size(dma_mask: u64) -> usize;
            safe fn hk_dma_rmb();
            safe fn hk_dma_wmb();
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/io.rs` (6 symbols).
#[macro_export]
macro_rules! hk_syms_drv_io {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_ioremap(phys: u64, len: usize) -> *mut u8;
            unsafe fn hk_ioremap_wc(phys: u64, len: usize) -> *mut u8;
            unsafe fn hk_iounmap(virt: *mut u8, len: usize);
            unsafe fn hk_ioport_inb(port: u16) -> u8;
            unsafe fn hk_ioport_outb(port: u16, val: u8);
            safe fn hk_wmb();
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/irq.rs` (2 symbols).
#[macro_export]
macro_rules! hk_syms_drv_irq {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_request_irq(irq_num: u32, handler: unsafe extern "C" fn(u32, *mut core::ffi::c_void) -> i32, ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>, err_out: *mut i32, ) -> *mut $crate::drv::HkIrqHandle;
            unsafe fn hk_free_irq(handle: *mut $crate::drv::HkIrqHandle);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/chardev.rs` (4 symbols).
#[macro_export]
macro_rules! hk_syms_drv_chardev {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_register_chardev(major: u16, minor: u16, name: *const u8, name_len: usize, owner: *const $crate::drv::HkModWeak, ops: *const $crate::drv::HkCharDevOps) -> i32;
            safe fn hk_unregister_chardev(major: u16, minor: u16);
            unsafe fn hk_file_set_private(file: *const $crate::fs::HkFile, priv_ptr: *mut core::ffi::c_void);
            unsafe fn hk_file_get_private(file: *const $crate::fs::HkFile) -> *mut core::ffi::c_void;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/file.rs` (9 symbols).
#[macro_export]
macro_rules! hk_syms_drv_file {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_file_pos(file: *const $crate::fs::HkFile) -> u64;
            unsafe fn hk_file_set_pos(file: *const $crate::fs::HkFile, pos: u64);
            unsafe fn hk_file_flags(file: *const $crate::fs::HkFile) -> u32;
            unsafe fn hk_file_rdev(file: *const $crate::fs::HkFile, major_out: *mut u16, minor_out: *mut u16) -> bool;
            unsafe fn hk_generic_llseek(file: *const $crate::fs::HkFile, size: u64, offset: i64, whence: i32, new_pos_out: *mut u64) -> i32;
            unsafe fn hk_iov_dest_len(dst: *const $crate::drv::HkIovDest) -> usize;
            unsafe fn hk_iov_dest_copy_to(dst: *mut $crate::drv::HkIovDest, src: *const u8, len: usize, copied_out: *mut usize) -> i32;
            unsafe fn hk_iov_src_len(src: *const $crate::drv::HkIovSource) -> usize;
            unsafe fn hk_iov_src_copy_from(src: *mut $crate::drv::HkIovSource, dst: *mut u8, len: usize, copied_out: *mut usize) -> i32;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/blk.rs` (19 symbols).
#[macro_export]
macro_rules! hk_syms_drv_blk {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_register_blkdev(major: u16, name: *const u8, name_len: usize) -> i32;
            unsafe fn hk_disk_name(prefix: *const u8, prefix_len: usize, index: u32, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_disk_add(major: u16, first_minor: u16, minors: u16, name: *const u8, name_len: usize, sectors: u64, limits: *const $crate::drv::HkQueueLimits, cache: $crate::drv::WriteCache, read_only: bool, parent: *const $crate::drv::HkDevice, owner: *const $crate::drv::HkModWeak, mq: *const $crate::drv::HkBlkMq, ops: *const $crate::drv::HkDiskOps, err_out: *mut i32) -> *mut $crate::drv::HkDiskHandle;
            unsafe fn hk_disk_del(handle: *mut $crate::drv::HkDiskHandle) -> u64;
            unsafe fn hk_bio_op(bio: *const $crate::drv::HkBio) -> u32;
            unsafe fn hk_bio_fua(bio: *const $crate::drv::HkBio) -> bool;
            unsafe fn hk_bio_sector(bio: *const $crate::drv::HkBio) -> u64;
            unsafe fn hk_bio_nr_segs(bio: *const $crate::drv::HkBio) -> usize;
            unsafe fn hk_bio_seg(bio: *const $crate::drv::HkBio, idx: usize, frame_out: *mut u64, offset_out: *mut usize, len_out: *mut usize) -> bool;
            unsafe fn hk_bio_fill_segs(bio: *const $crate::drv::HkBio, out: *mut $crate::drv::HkBioSeg, cap: usize) -> usize;
            unsafe fn hk_bio_endio(bio: *mut $crate::drv::HkBio, errno: i32);
            unsafe fn hk_unregister_blkdev(major: u16, name: *const u8, name_len: usize);
            unsafe fn hk_bio_set_status(bio: *mut $crate::drv::HkBio, errno: i32);
            unsafe fn hk_bio_list_push(list: *mut $crate::drv::HkBioList, bio: *mut $crate::drv::HkBio);
            unsafe fn hk_blkmq_create(hw_ops: *const $crate::drv::HkMqOps, nr_hw: usize, poll_ops: *const $crate::drv::HkMqOps, nr_poll: usize, err_out: *mut i32) -> *mut $crate::drv::HkBlkMq;
            unsafe fn hk_blkmq_complete(mq: *const $crate::drv::HkBlkMq, hctx_idx: usize);
            unsafe fn hk_blkmq_poll_all(mq: *const $crate::drv::HkBlkMq);
            unsafe fn hk_blkmq_release(mq: *const $crate::drv::HkBlkMq);
            unsafe fn hk_blkmq_free(mq: *mut $crate::drv::HkBlkMq);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/tty.rs` (8 symbols).
#[macro_export]
macro_rules! hk_syms_drv_tty {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_tty_create(name: *const u8, name_len: usize, major: u16, minor: u16, parent: *const $crate::drv::HkDevice, owner: *const $crate::drv::HkModWeak, serial_termios: bool, ops: *const $crate::drv::HkTtyOps, err_out: *mut i32) -> *mut $crate::drv::HkTtyHandle;
            unsafe fn hk_tty_hangup(tty: *const $crate::drv::HkTtyHandle);
            unsafe fn hk_tty_write_wakeup(tty: *const $crate::drv::HkTtyHandle);
            unsafe fn hk_tty_flush_flip(tty: *const $crate::drv::HkTtyHandle);
            unsafe fn hk_tty_destroy(tty: *mut $crate::drv::HkTtyHandle);
            unsafe fn hk_console_register_tty(tty: *const $crate::drv::HkTtyHandle, flags: u16) -> *mut $crate::drv::HkConsoleHandle;
            unsafe fn hk_console_unregister(con: *mut $crate::drv::HkConsoleHandle);
            safe fn hk_console_defer_kick();
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/net.rs` (37 symbols).
#[macro_export]
macro_rules! hk_syms_drv_net {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_skb_alloc(headroom: usize, data_len: usize, gfp_atomic: bool) -> *mut $crate::drv::HkSkb;
            unsafe fn hk_skb_put(skb: *mut $crate::drv::HkSkb, len: usize) -> *mut u8;
            unsafe fn hk_skb_data(skb: *const $crate::drv::HkSkb) -> *const u8;
            unsafe fn hk_skb_head(skb: *const $crate::drv::HkSkb) -> *const u8;
            unsafe fn hk_skb_len(skb: *const $crate::drv::HkSkb) -> usize;
            unsafe fn hk_skb_tx_info(skb: *const $crate::drv::HkSkb, out: *mut $crate::drv::HkSkbTx);
            unsafe fn hk_skb_head_mut(skb: *mut $crate::drv::HkSkb) -> *mut u8;
            unsafe fn hk_skb_may_pull(skb: *mut $crate::drv::HkSkb, len: usize) -> bool;
            unsafe fn hk_skb_pad_to(skb: *mut $crate::drv::HkSkb, len: usize) -> bool;
            unsafe fn hk_skb_dma_map(skb: *const $crate::drv::HkSkb, dma_mask: u64, out: *mut $crate::drv::HkDmaSeg, max: usize) -> usize;
            unsafe fn hk_skb_dma_unmap(segs: *const $crate::drv::HkDmaSeg, n: usize);
            unsafe fn hk_skb_free(skb: *mut $crate::drv::HkSkb);
            unsafe fn hk_netif_receive_skb(dev: *const $crate::drv::HkNetDev, skb: *mut $crate::drv::HkSkb);
            unsafe fn hk_netdev_register(template: *const u8, template_len: usize, mac: *const u8, mac_random: bool, parent: *const $crate::drv::HkDevice, init_carrier_off: bool, ops: *const $crate::drv::HkNetDevOps, err_out: *mut i32) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_netdev_unregister(dev: *mut $crate::drv::HkNetDev);
            unsafe fn hk_netdev_downgrade(dev: *const $crate::drv::HkNetDev) -> *mut $crate::drv::HkNetDevWeak;
            unsafe fn hk_netdev_weak_upgrade(weak: *const $crate::drv::HkNetDevWeak) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_netdev_put(dev: *mut $crate::drv::HkNetDev);
            unsafe fn hk_netdev_weak_free(weak: *mut $crate::drv::HkNetDevWeak);
            unsafe fn hk_netdev_name(dev: *const $crate::drv::HkNetDev, buf: *mut u8, cap: usize) -> usize;
            unsafe fn hk_netdev_carrier_ok(dev: *const $crate::drv::HkNetDev) -> bool;
            unsafe fn hk_netdev_carrier_on(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_netdev_carrier_off(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_netdev_running(dev: *const $crate::drv::HkNetDev) -> bool;
            unsafe fn hk_netdev_restart(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_netdev_rx_packet(dev: *const $crate::drv::HkNetDev, len: usize);
            unsafe fn hk_netdev_tx_sent(dev: *const $crate::drv::HkNetDev, packets: u64, bytes: u64);
            unsafe fn hk_netdev_inc_multicast(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_netdev_inc_rx_errors(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_netdev_inc_rx_dropped(dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_napi_create(weight: usize, poll_fn: unsafe extern "C" fn(*mut core::ffi::c_void, usize) -> usize, ctx: *mut core::ffi::c_void, drop_ctx: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>, err_out: *mut i32, ) -> *mut $crate::drv::HkNapi;
            unsafe fn hk_napi_enable(napi: *const $crate::drv::HkNapi);
            unsafe fn hk_napi_disable(napi: *const $crate::drv::HkNapi);
            unsafe fn hk_napi_schedule(napi: *const $crate::drv::HkNapi);
            unsafe fn hk_napi_complete_done(napi: *const $crate::drv::HkNapi, work_done: usize) -> bool;
            unsafe fn hk_napi_polls(napi: *const $crate::drv::HkNapi) -> u64;
            unsafe fn hk_napi_destroy(napi: *mut $crate::drv::HkNapi);
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/input.rs` (12 symbols).
#[macro_export]
macro_rules! hk_syms_drv_input {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_input_builder_new(name: *const u8, name_len: usize, phys: *const u8, phys_len: usize, uniq: *const u8, uniq_len: usize, id: *const $crate::drv::HkInputId, err_out: *mut i32) -> *mut $crate::drv::HkInputBuilder;
            unsafe fn hk_input_builder_set_bit(builder: *mut $crate::drv::HkInputBuilder, kind: u32, bit: u16);
            unsafe fn hk_input_builder_set_abs(builder: *mut $crate::drv::HkInputBuilder, axis: u16, info: *const $crate::drv::HkInputAbsInfo);
            unsafe fn hk_input_builder_set_keymap(builder: *mut $crate::drv::HkInputBuilder, map: *const u16, len: usize) -> i32;
            unsafe fn hk_input_builder_set_ops(builder: *mut $crate::drv::HkInputBuilder, ops: *const $crate::drv::HkInputDevOps) -> i32;
            unsafe fn hk_input_builder_free(builder: *mut $crate::drv::HkInputBuilder);
            unsafe fn hk_input_register(builder: *mut $crate::drv::HkInputBuilder, err_out: *mut i32) -> *mut $crate::drv::HkInputDev;
            unsafe fn hk_input_unregister(dev: *const $crate::drv::HkInputDev);
            unsafe fn hk_input_put(dev: *mut $crate::drv::HkInputDev);
            unsafe fn hk_input_event(dev: *const $crate::drv::HkInputDev, type_: u16, code: u16, value: i32);
            unsafe fn hk_input_sync(dev: *const $crate::drv::HkInputDev);
            unsafe fn hk_input_lookup_keycode(dev: *const $crate::drv::HkInputDev, index: usize) -> u16;
        }
    };
}

/// Exported kernel symbols from `kernel/module/exports/drm.rs` (4 symbols).
#[macro_export]
macro_rules! hk_syms_drv_drm {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_boot_fb_info(out: *mut $crate::drv::HkBootFbInfo) -> i32;
            unsafe fn hk_drm_register(cfg: *const $crate::drv::HkDrmConfig, ops: *const $crate::drv::HkDrmOps, out_minor: *mut u32, err_out: *mut i32) -> *mut $crate::drv::HkDrmDev;
            unsafe fn hk_drm_unregister(dev: *const $crate::drv::HkDrmDev);
            unsafe fn hk_drm_put(dev: *mut $crate::drv::HkDrmDev);
        }
    };
}

/// Exported VFS path/file/dir helpers from `kernel/module/exports/vfs.rs` (21 symbols).
#[macro_export]
macro_rules! hk_syms_vfs {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_vfs_lookup_path(path: *const u8, len: usize, follow: bool, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_lookup_child(parent: *const $crate::fs::HkVfsPath, name: *const u8, len: usize, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_path_clone(path: *const $crate::fs::HkVfsPath) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_path_put(path: *mut $crate::fs::HkVfsPath);
            unsafe fn hk_vfs_path_stat(path: *const $crate::fs::HkVfsPath, out: *mut $crate::fs::HkVfsStat) -> i32;
            unsafe fn hk_vfs_read_file(path: *const $crate::fs::HkVfsPath, pos: u64, dst: *mut u8, len: usize) -> isize;
            unsafe fn hk_vfs_write_file(path: *const $crate::fs::HkVfsPath, pos: u64, src: *const u8, len: usize, trunc: bool) -> isize;
            unsafe fn hk_vfs_create(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize, mode: u16, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_mkdir(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize, mode: u16, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_mknod(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize, mode: u16, rdev: u64, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_symlink(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize, target: *const u8, target_len: usize, err_out: *mut i32) -> *mut $crate::fs::HkVfsPath;
            unsafe fn hk_vfs_readlink(path: *const $crate::fs::HkVfsPath, buf: *mut u8, cap: usize) -> isize;
            unsafe fn hk_vfs_unlink(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize) -> i32;
            unsafe fn hk_vfs_rmdir(dir: *const $crate::fs::HkVfsPath, name: *const u8, len: usize) -> i32;
            unsafe fn hk_vfs_rename(old_dir: *const $crate::fs::HkVfsPath, old_name: *const u8, old_len: usize, new_dir: *const $crate::fs::HkVfsPath, new_name: *const u8, new_len: usize, flags: u32) -> i32;
            unsafe fn hk_vfs_setattr(path: *const $crate::fs::HkVfsPath, attr: *const $crate::fs::HkIattr) -> i32;
            unsafe fn hk_vfs_getxattr(path: *const $crate::fs::HkVfsPath, name: *const u8, name_len: usize, val: *mut u8, val_len: usize) -> isize;
            unsafe fn hk_vfs_setxattr(path: *const $crate::fs::HkVfsPath, name: *const u8, name_len: usize, val: *const u8, val_len: usize, flags: u32) -> i32;
            unsafe fn hk_vfs_listxattr(path: *const $crate::fs::HkVfsPath, buf: *mut u8, buf_len: usize) -> isize;
            unsafe fn hk_vfs_removexattr(path: *const $crate::fs::HkVfsPath, name: *const u8, name_len: usize) -> i32;
            unsafe fn hk_vfs_readdir(path: *const $crate::fs::HkVfsPath, cb: $crate::fs::HkVfsReaddirCb, ctx: *mut core::ffi::c_void) -> i32;
        }
    };
}

/// Exported extended networking, RTNL link, Netfilter, Netlink, and sysctl
/// symbols from `kernel/module/exports/net_ext.rs` (46 symbols).
#[macro_export]
macro_rules! hk_syms_drv_net_ext {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_skb_push(skb: *mut $crate::drv::HkSkb, len: usize) -> *mut u8;
            unsafe fn hk_skb_pull(skb: *mut $crate::drv::HkSkb, len: usize) -> bool;
            unsafe fn hk_skb_unpull(skb: *mut $crate::drv::HkSkb, len: usize) -> bool;
            unsafe fn hk_skb_trim(skb: *mut $crate::drv::HkSkb, len: usize) -> bool;
            unsafe fn hk_skb_clone(skb: *const $crate::drv::HkSkb, gfp_atomic: bool) -> *mut $crate::drv::HkSkb;
            unsafe fn hk_skb_linearize(skb: *mut $crate::drv::HkSkb) -> bool;
            unsafe fn hk_skb_set_dev(skb: *mut $crate::drv::HkSkb, dev: *const $crate::drv::HkNetDev);
            unsafe fn hk_skb_dev(skb: *const $crate::drv::HkSkb) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_skb_ct_state(skb: *const $crate::drv::HkSkb) -> u8;
            unsafe fn hk_skb_set_ct_state(skb: *mut $crate::drv::HkSkb, state: u8);
            unsafe fn hk_skb_ct_flags(skb: *const $crate::drv::HkSkb) -> u8;
            unsafe fn hk_skb_set_ct_flags(skb: *mut $crate::drv::HkSkb, flags: u8);
            unsafe fn hk_skb_mark(skb: *const $crate::drv::HkSkb) -> u32;
            unsafe fn hk_skb_set_mark(skb: *mut $crate::drv::HkSkb, mark: u32);
            unsafe fn hk_skb_dev_queue_xmit(skb: *mut $crate::drv::HkSkb) -> i32;
            unsafe fn hk_skb_netif_rx(skb: *mut $crate::drv::HkSkb) -> bool;
            unsafe fn hk_skb_set_protocol(skb: *mut $crate::drv::HkSkb, proto_be: u16);
            unsafe fn hk_skb_protocol(skb: *const $crate::drv::HkSkb) -> u16;
            unsafe fn hk_skb_set_csum_unnecessary(skb: *mut $crate::drv::HkSkb);
            unsafe fn hk_netdev_alloc_rtnl(name: *const u8, name_len: usize, mac: *const u8, ops: *const $crate::drv::HkVirtNetDevOps, err_out: *mut i32) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_netdev_ifindex(dev: *const $crate::drv::HkNetDev) -> u32;
            unsafe fn hk_netdev_netns_id(dev: *const $crate::drv::HkNetDev) -> u64;
            unsafe fn hk_netdev_mac(dev: *const $crate::drv::HkNetDev, out: *mut u8);
            unsafe fn hk_netdev_mtu(dev: *const $crate::drv::HkNetDev) -> u32;
            unsafe fn hk_netdev_is_up(dev: *const $crate::drv::HkNetDev) -> bool;
            unsafe fn hk_netdev_get_by_index(netns_id: u64, ifindex: u32) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_netdev_get_by_name(netns_id: u64, name: *const u8, name_len: usize) -> *mut $crate::drv::HkNetDev;
            unsafe fn hk_netdev_primary_ipv4(dev: *const $crate::drv::HkNetDev, addr_out: *mut u8) -> bool;
            unsafe fn hk_netdev_set_rx_handler(dev: *const $crate::drv::HkNetDev, cb: Option<$crate::drv::HkRxHandlerFn>, ctx: *mut core::ffi::c_void) -> i32;
            unsafe fn hk_rtnl_register_link_ops(kind: *const u8, kind_len: usize, ops: *const $crate::drv::HkRtnlLinkOps) -> i32;
            unsafe fn hk_rtnl_unregister_link_ops(kind: *const u8, kind_len: usize);
            unsafe fn hk_nf_register_hook(pf: u8, hook: u8, priority: i32, func: $crate::drv::HkNfHookFn, ctx: *mut core::ffi::c_void, err_out: *mut i32) -> u64;
            safe fn hk_nf_unregister_hook(id: u64) -> bool;
            unsafe fn hk_nf_hook_run(pf: u8, hook: u8, netns_id: u64, in_dev: *const $crate::drv::HkNetDev, out_dev: *const $crate::drv::HkNetDev, skb: *mut $crate::drv::HkSkb) -> u32;
            unsafe fn hk_nfnl_register_subsys(subsys_id: u8, handler: $crate::drv::HkNfnlHandlerFn, ctx: *mut core::ffi::c_void) -> i32;
            safe fn hk_nfnl_unregister_subsys(subsys_id: u8);
            unsafe fn hk_nl_unicast(nl_sock: *const $crate::drv::HkNlSock, data: *const u8, len: usize) -> i32;
            unsafe fn hk_nl_unicast_pid(netns_id: u64, protocol: i32, portid: u32, data: *const u8, len: usize) -> i32;
            unsafe fn hk_nl_broadcast(netns_id: u64, protocol: i32, group: u32, data: *const u8, len: usize) -> i32;
            unsafe fn hk_genl_register_family(name: *const u8, name_len: usize, version: u8, ops: *const $crate::drv::HkGenlOp, ops_len: usize, handler: $crate::drv::HkGenlHandlerFn, ctx: *mut core::ffi::c_void, id_out: *mut u16) -> i32;
            safe fn hk_genl_unregister_family(family_id: u16);
            unsafe fn hk_iscsi_nl_register(handler: $crate::drv::HkIscsiNlFn, ctx: *mut core::ffi::c_void) -> i32;
            safe fn hk_iscsi_nl_unregister();
            unsafe fn hk_net_sysctl_register_int(path: *const u8, path_len: usize, default_val: i32, lo: i32, hi: i32, err_out: *mut i32) -> *mut $crate::drv::HkNetSysctl;
            unsafe fn hk_net_sysctl_get(ctl: *const $crate::drv::HkNetSysctl) -> i32;
            unsafe fn hk_net_sysctl_unregister(ctl: *mut $crate::drv::HkNetSysctl);
        }
    };
}

/// Exported kernel socket symbols from `kernel/module/exports/ksock.rs` (16 symbols).
#[macro_export]
macro_rules! hk_syms_drv_ksock {
    ($($mode:tt)+) => {
        $crate::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_ksock_create(netns_id: u64, family: i32, stype: i32, proto: i32, err_out: *mut i32) -> *mut $crate::drv::HkKSock;
            unsafe fn hk_ksock_from_fd(fd: i32, err_out: *mut i32) -> *mut $crate::drv::HkKSock;
            unsafe fn hk_ksock_close(sock: *mut $crate::drv::HkKSock);
            unsafe fn hk_ksock_bind(sock: *const $crate::drv::HkKSock, addr: *const u8, addr_len: usize) -> i32;
            unsafe fn hk_ksock_connect(sock: *const $crate::drv::HkKSock, addr: *const u8, addr_len: usize, nonblock: bool) -> i32;
            unsafe fn hk_ksock_getname(sock: *const $crate::drv::HkKSock, peer: bool, buf: *mut u8, cap: usize) -> isize;
            unsafe fn hk_ksock_send(sock: *const $crate::drv::HkKSock, data: *const u8, len: usize, flags: i32) -> isize;
            unsafe fn hk_ksock_sendto(sock: *const $crate::drv::HkKSock, data: *const u8, len: usize, flags: i32, addr: *const u8, addr_len: usize) -> isize;
            unsafe fn hk_ksock_recv(sock: *const $crate::drv::HkKSock, buf: *mut u8, len: usize, flags: i32) -> isize;
            unsafe fn hk_ksock_recvfrom(sock: *const $crate::drv::HkKSock, buf: *mut u8, len: usize, flags: i32, addr_out: *mut u8, addr_cap: *mut usize) -> isize;
            unsafe fn hk_ksock_poll(sock: *const $crate::drv::HkKSock) -> u16;
            unsafe fn hk_ksock_shutdown(sock: *const $crate::drv::HkKSock, how: i32) -> i32;
            unsafe fn hk_ksock_set_timeout_ms(sock: *const $crate::drv::HkKSock, recv_ms: u64, send_ms: u64);
            unsafe fn hk_ksock_set_udp_encap(sock: *const $crate::drv::HkKSock, cb: Option<$crate::drv::HkUdpEncapFn>, ctx: *mut core::ffi::c_void) -> i32;
            unsafe fn hk_ksock_set_v6only(sock: *const $crate::drv::HkKSock, v6only: bool) -> i32;
            unsafe fn hk_ksock_set_reuseaddr(sock: *const $crate::drv::HkKSock, on: bool) -> i32;
        }
    };
}

/// Convenience macro emitting `unsafe extern "C"` imports for all driver and
/// firmware symbols imported by `modules/hk_mod/drv_abi.rs`.
#[macro_export]
macro_rules! hk_syms_drv_all {
    (@extern_imports) => {
        $crate::hk_syms_drv_core!(@extern_imports);
        $crate::hk_syms_drv_sync!(@extern_imports);
        $crate::hk_syms_drv_task!(@extern_imports);
        $crate::hk_syms_drv_time!(@extern_imports);
        $crate::hk_syms_drv_dev!(@extern_imports);
        $crate::hk_syms_drv_pci!(@extern_imports);
        $crate::hk_syms_drv_dma!(@extern_imports);
        $crate::hk_syms_drv_io!(@extern_imports);
        $crate::hk_syms_drv_irq!(@extern_imports);
        $crate::hk_syms_drv_chardev!(@extern_imports);
        $crate::hk_syms_drv_file!(@extern_imports);
        $crate::hk_syms_drv_blk!(@extern_imports);
        $crate::hk_syms_drv_tty!(@extern_imports);
        $crate::hk_syms_drv_net!(@extern_imports);
        $crate::hk_syms_drv_net_ext!(@extern_imports);
        $crate::hk_syms_drv_ksock!(@extern_imports);
        $crate::hk_syms_drv_input!(@extern_imports);
        $crate::hk_syms_drv_drm!(@extern_imports);
        $crate::hk_syms_firmware!(@extern_imports);
    };
}

/// Total number of `hk_*` runtime symbols imported by `hk-mod` and verified
/// against `hk-kernel` at compile time (excluding the `module_layout` sentinel).
pub const HK_IMPORTED_SYM_COUNT: usize = crate::hk_syms_core!(@count)
    + crate::hk_syms_firmware!(@count)
    + crate::hk_syms_blk_fs!(@count)
    + crate::hk_syms_fs!(@count)
    + crate::hk_syms_vfs!(@count)
    + crate::hk_syms_drv_core!(@count)
    + crate::hk_syms_drv_sync!(@count)
    + crate::hk_syms_drv_task!(@count)
    + crate::hk_syms_drv_time!(@count)
    + crate::hk_syms_drv_dev!(@count)
    + crate::hk_syms_drv_pci!(@count)
    + crate::hk_syms_drv_dma!(@count)
    + crate::hk_syms_drv_io!(@count)
    + crate::hk_syms_drv_irq!(@count)
    + crate::hk_syms_drv_chardev!(@count)
    + crate::hk_syms_drv_file!(@count)
    + crate::hk_syms_drv_blk!(@count)
    + crate::hk_syms_drv_tty!(@count)
    + crate::hk_syms_drv_net!(@count)
    + crate::hk_syms_drv_net_ext!(@count)
    + crate::hk_syms_drv_ksock!(@count)
    + crate::hk_syms_drv_input!(@count)
    + crate::hk_syms_drv_drm!(@count);

/// Total number of exported kernel C-ABI functions verified against `hk-kernel`
/// at compile time (`module_layout` + all `hk_*` symbols).
pub const HK_VERIFIED_SYM_COUNT: usize =
    crate::hk_syms_module_layout!(@count) + HK_IMPORTED_SYM_COUNT;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_counts() {
        assert_eq!(HK_IMPORTED_SYM_COUNT, 466);
        assert_eq!(HK_VERIFIED_SYM_COUNT, 467);
    }
}
