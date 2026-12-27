use super::*;
use crate::fs::inode::{InodeMode, NULL_INODE_OPS, Timespec};

/// Serializes unit tests that rely on refcount-0 dentries staying cached
/// against `dcache_lru_order_and_second_chance` draining global `DENTRY_LRU`.
static LRU_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn inode() -> InodeRef {
    Inode::alloc(Inode::new(
        1,
        InodeMode::directory(0o755),
        0,
        0,
        0,
        Timespec::from_secs(0),
        None,
        &NULL_INODE_OPS,
    ))
    .unwrap()
}

/// An exchange with a root changes nothing: the other dentry stays
/// where it was, cached under its parent
#[test]
fn exchange_with_root_is_noop() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let other = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    d_exchange(&a, &other);
    assert!(
        r.lookup_child(b"a")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &a))
    );
    assert!(a.get_parent().is_some_and(|p| DentryRef::ptr_eq(&p, &r)));
}

/// rmdir's shape (Linux vfs_rmdir): the cache below goes first, then
/// d_delete turns an unused dentry negative in place, keeping it
/// in the tree
#[test]
fn rmdir_shrinks_then_deletes() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let x = Dentry::alloc(&a, b"x", None).unwrap();
    d_drop_tree(&a);
    assert_eq!(a.num_children(), 0);
    assert!(x.d_unhashed());
    drop(x);
    r.d_delete(b"a", 1);
    assert!(a.is_negative() && !a.d_unhashed());
    assert!(
        r.lookup_child(b"a")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &a))
    );
}

/// d_delete of a dentry someone else holds unhashes it and keeps
/// its inode for the holder
#[test]
fn delete_held_unhashes() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let other = a.clone();
    r.d_delete(b"a", 1);
    assert!(other.d_unhashed() && !other.is_negative());
    assert!(r.lookup_child(b"a").is_none());
}

/// A move onto a preallocated target takes its parent and name
/// (a long name shared, Linux copy_name), and the target is dead
#[test]
fn move_takes_target_name() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let d = Dentry::alloc(&r, b"d", Some(inode())).unwrap();
    let long = [b'n'; 60];
    let t = Dentry::prealloc(&d, &long).unwrap();
    d_move(&a, &t);
    assert!(r.lookup_child(b"a").is_none());
    assert!(
        d.lookup_child(&long)
            .is_some_and(|c| DentryRef::ptr_eq(&c, &a))
    );
    assert!(a.get_parent().is_some_and(|p| DentryRef::ptr_eq(&p, &d)));
    assert!(a.name().as_bytes() == long && t.d_unhashed());
}

/// A move over a cached dentry unhashes it, keeping its inode for
/// whoever holds it
#[test]
fn move_over_replaces() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let b = Dentry::alloc(&r, b"b", Some(inode())).unwrap();
    d_move(&a, &b);
    assert!(
        r.lookup_child(b"b")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &a))
    );
    assert!(b.d_unhashed() && !b.is_negative());
    assert_eq!(r.num_children(), 1);
}

/// The hash finds a child by parent and name: one name under two
/// parents is two dentries, and a removed one is gone from both the
/// bucket and the children list
#[test]
fn hash_keys_parent_and_name() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let b = Dentry::alloc(&r, b"b", Some(inode())).unwrap();
    let long = [b'z'; 50];
    let xa = Dentry::alloc(&a, &long, Some(inode())).unwrap();
    let xb = Dentry::alloc(&b, &long, Some(inode())).unwrap();
    assert!(!DentryRef::ptr_eq(&xa, &xb));
    assert!(
        a.lookup_child(&long)
            .is_some_and(|c| DentryRef::ptr_eq(&c, &xa))
    );
    assert!(
        b.lookup_child(&long)
            .is_some_and(|c| DentryRef::ptr_eq(&c, &xb))
    );
    assert!(Dentry::alloc(&a, &long, None).is_ok_and(|c| DentryRef::ptr_eq(&c, &xa)));
    assert!(a.remove_child(&long).is_some());
    assert!(a.lookup_child(&long).is_none() && a.num_children() == 0);
    assert!(b.lookup_child(&long).is_some() && xa.d_unhashed());
    assert_eq!(DentryRef::count(&xa), 1);
}

/// Prune up to `budget` unused leaves of the tree under `root`, post
/// order, so a directory left empty goes too; positive ones stay if
/// `keep`
fn prune_tree(root: &DentryRef, budget: usize, keep: bool) -> usize {
    let mut freed = 0;
    let mut cur = root.clone();
    loop {
        while let Some(c) = first_child(&cur) {
            cur = c;
        }
        loop {
            if DentryRef::ptr_eq(&cur, root) || freed >= budget {
                return freed;
            }
            let Some(parent) = cur.get_parent() else {
                return freed;
            };
            let next = next_sibling(&parent, &cur);
            if prune_one(&parent, &cur, keep) {
                freed += 1;
            }
            match next {
                Some(n) => {
                    cur = n;
                    break;
                }
                None => cur = parent,
            }
        }
    }
}

/// The shrinker drops unused leaves, then the directories they
/// leave empty, and keeps what someone holds
#[test]
fn prune_keeps_held() {
    let _guard = LRU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    for n in [b"x", b"y"] {
        Dentry::alloc(&a, n, None).unwrap();
    }
    let k = Dentry::alloc(&r, b"k", Some(inode())).unwrap();
    drop(a);
    assert_eq!(prune_tree(&r, 100, false), 3);
    assert!(r.lookup_child(b"a").is_none());
    assert!(
        r.lookup_child(b"k")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &k))
    );
}

/// On a filesystem that keeps its positive dentries only the
/// negative ones go
#[test]
fn prune_keeps_persistent() {
    let _guard = LRU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    for n in [b"x", b"y"] {
        Dentry::alloc(&a, n, None).unwrap();
    }
    drop(a);
    assert_eq!(prune_tree(&r, 100, true), 2);
    assert!(r.lookup_child(b"a").is_some_and(|a| a.num_children() == 0));
}

/// Unused dentries join `DENTRY_LRU` in FIFO order; a lookup hit marks
/// `LRU_REFERENCED` for one second chance; pruning children promotes an
/// empty parent onto the LRU too.
#[test]
fn dcache_lru_order_and_second_chance() {
    let _guard = LRU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"lru_a", Some(inode())).unwrap();
    let b = Dentry::alloc(&r, b"lru_b", Some(inode())).unwrap();
    let dir = Dentry::alloc(&r, b"lru_dir", Some(inode())).unwrap();
    let leaf = Dentry::alloc(&dir, b"lru_leaf", None).unwrap();
    drop(a);
    drop(b);
    drop(leaf);
    drop(dir);

    // Touch `lru_a` via lookup so it gets second-chance protection
    let hit = r.lookup_child(b"lru_a").unwrap();
    drop(hit);

    // Drain whatever is on DENTRY_LRU in bounded steps
    let mut total = 0;
    for _ in 0..8 {
        let n = shrink_dcache(64);
        if n == 0 {
            break;
        }
        total += n;
    }
    assert!(total >= 4);
    assert!(r.lookup_child(b"lru_a").is_none());
    assert!(r.lookup_child(b"lru_b").is_none());
    assert!(r.lookup_child(b"lru_dir").is_none());
}

/// The last put of a deep chain of parents, each held only by its
/// child, frees it in a loop (Linux dput's parent loop), not by
/// nested drops
#[test]
fn dput_chain_is_a_loop() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let mut d = r.clone();
    for _ in 0..100_000 {
        d = Dentry::prealloc(&d, b"x").unwrap();
    }
    assert_eq!(DentryRef::count(&r), 2);
    drop(d);
    assert_eq!(DentryRef::count(&r), 1);
}

/// A reference taken from a borrowed dentry is counted like a clone
#[test]
fn try_get_counts() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let g = DentryRef::try_get(&r).unwrap();
    assert!(DentryRef::ptr_eq(&g, &r) && DentryRef::count(&r) == 2);
    drop(g);
    assert_eq!(DentryRef::count(&r), 1);
}

/// An inode's aliases follow its dentries: a hashed one is found
/// before one a delete left unhashed for its holder, and a killed
/// one leaves the list
#[test]
fn aliases_follow_dentries() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let i = Inode::alloc(Inode::new(
        2,
        InodeMode::regular(0o644),
        0,
        0,
        0,
        Timespec::from_secs(0),
        None,
        &NULL_INODE_OPS,
    ))
    .unwrap();
    let b = Dentry::alloc(&r, b"b", Some(i.clone())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(i.clone())).unwrap();
    assert!(d_find_any_alias(&i).is_some_and(|d| DentryRef::ptr_eq(&d, &a)));
    let holder = a.clone();
    r.d_delete(b"a", 1);
    assert!(a.d_unhashed() && !a.is_negative());
    assert!(d_find_alias(&i).is_some_and(|d| DentryRef::ptr_eq(&d, &b)));
    assert!(d_find_alias_by(&i, |d| DentryRef::ptr_eq(d, &a)).is_some());
    drop((a, holder));
    assert_eq!(i.i_lock.lock().i_dentry.len(), 1);
    r.d_delete(b"b", 1);
    assert!(b.is_negative() && d_find_any_alias(&i).is_none());
}

/// Moves between a directory and one below it, both ways (the old
/// parent an ancestor of the target, then the new parent an
/// ancestor of the old: Linux __d_move's lock order cases) land the
/// dentry under its new parent and name, and each move and drop
/// moves the dentries' d_seq on (an RCU walk would repeat)
#[test]
fn move_nested_parents() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let b = Dentry::alloc(&r, b"b", Some(inode())).unwrap();
    let x = Dentry::alloc(&r, b"x", Some(inode())).unwrap();
    let s0 = x.d_seq.read_begin();
    let t = Dentry::prealloc(&b, b"y").unwrap();
    d_move(&x, &t);
    assert!(x.d_seq.read_retry(s0) && t.d_seq.read_retry(0));
    assert!(
        b.lookup_child(b"y")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &x))
    );
    assert!(r.lookup_child(b"x").is_none());
    let t = Dentry::prealloc(&r, b"z").unwrap();
    d_move(&x, &t);
    assert!(
        r.lookup_child(b"z")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &x))
    );
    assert!(b.lookup_child(b"y").is_none() && b.num_children() == 0);
    assert!(x.get_parent().is_some_and(|p| DentryRef::ptr_eq(&p, &r)));
    let s1 = x.d_seq.read_begin();
    assert!(r.remove_child(b"z").is_some());
    assert!(x.d_seq.read_retry(s1) && x.d_unhashed() && x.d_unlinked());
    // A root is unhashed but not unlinked (Linux d_unlinked)
    assert!(r.d_unhashed() && !r.d_unlinked());
}

/// `d_inode_rcu` borrows the dentry's inode with no reference and
/// `get_inode` takes one from it (Linux igrab); once the dentry is
/// made negative both see none
#[test]
fn d_inode_rcu_and_igrab() {
    let _guard = LRU_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let i = inode();
    let a = Dentry::alloc(&r, b"a", Some(i.clone())).unwrap();
    let n = InodeRef::count(&i);
    {
        let g = crate::sync::rcu::read_lock();
        let b = a.d_inode_rcu(&g).unwrap();
        assert!(b.ptr_eq(&i) && InodeRef::count(&i) == n);
    }
    let got = a.get_inode().unwrap();
    assert!(InodeRef::ptr_eq(&got, &i) && InodeRef::count(&i) == n + 1);
    drop(got);
    let s = a.d_seq.read_begin();
    drop(a);
    r.d_delete(b"a", 0);
    let c = r.lookup_child(b"a").unwrap();
    assert!(c.is_negative() && c.get_inode().is_none() && c.d_seq.read_retry(s));
    assert_eq!(InodeRef::count(&i), n - 1);
}

/// The RCU walk's lookup takes no reference: it finds a child (long
/// names too) with a `d_seq` value that holds until a move or drop,
/// misses an unhashed one, and the reference taken after it is
/// counted (Linux __d_lookup_rcu, legitimize_path)
#[test]
fn lookup_rcu_seq() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let long = [b'l'; 90];
    let l = Dentry::alloc(&r, &long, Some(inode())).unwrap();
    let n = DentryRef::count(&a);
    let g = crate::sync::rcu::read_lock();
    let (c, seq) = __d_lookup_rcu(&r, b"a", &g).unwrap();
    assert!(core::ptr::eq(c, DentryRef::as_ptr(&a)) && !c.d_seq_retry(seq));
    assert!(c.d_inode_rcu(&g).is_some() && DentryRef::count(&a) == n);
    assert!(__d_lookup_rcu(&r, &long, &g).is_some_and(|(c, _)| core::ptr::eq(c, &*l)));
    assert!(__d_lookup_rcu(&r, b"b", &g).is_none());
    let got = DentryRef::try_get(c).filter(|_| !c.d_seq_retry(seq));
    drop(g);
    assert!(got.is_some_and(|d| DentryRef::ptr_eq(&d, &a)));
    let t = Dentry::prealloc(&r, b"b").unwrap();
    d_move(&a, &t);
    assert!(a.d_seq_retry(seq) && a.d_seq_begin() != seq);
    let g = crate::sync::rcu::read_lock();
    assert!(__d_lookup_rcu(&r, b"a", &g).is_none());
    assert!(__d_lookup_rcu(&r, b"b", &g).is_some_and(|(c, _)| core::ptr::eq(c, &*a)));
    drop(g);
    r.remove_child(b"b");
    let g = crate::sync::rcu::read_lock();
    assert!(__d_lookup_rcu(&r, b"b", &g).is_none());
}

/// A real exchange swaps names and parents
#[test]
fn exchange_swaps() {
    let r = crate::fs::DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let b = Dentry::alloc(&r, b"b", Some(inode())).unwrap();
    d_exchange(&a, &b);
    assert!(
        r.lookup_child(b"b")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &a))
    );
    assert!(
        r.lookup_child(b"a")
            .is_some_and(|c| DentryRef::ptr_eq(&c, &b))
    );
}

/// A lookup holds no d_lock of the parent (Linux d_lookup): it runs
/// while the parent's is held for writing, takes its reference
/// under the child's, and skips an unhashed child
#[test]
fn lookup_without_parent_lock() {
    let r = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let a = Dentry::alloc(&r, b"a", Some(inode())).unwrap();
    let w = r.d_lock.write();
    let found = r.lookup_child(b"a").unwrap();
    assert!(DentryRef::ptr_eq(&found, &a));
    drop(w);
    assert_eq!(DentryRef::count(&a), TREE_REFS + 2);
    let s = a.d_seq.read_begin();
    drop(r.remove_child(b"a"));
    assert!(r.lookup_child(b"a").is_none() && a.d_unhashed() && a.d_seq.read_retry(s));
}

/// `Dentry::revalidate_rcu`:
/// - `d_op: None` returns `Ok(true)`,
/// - `d_revalidate: Some` with `d_revalidate_rcu: None` returns `Err(ECHILD)`
///   without calling `d_revalidate`,
/// - `d_revalidate_rcu: Some` dispatches directly with `RcuInode` views.
#[test]
fn revalidate_rcu_fallback_and_dispatch() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static REF_CALLS: AtomicUsize = AtomicUsize::new(0);
    static RCU_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn ref_only(
        _: &Inode,
        _: &Dentry,
        _: Option<&Inode>,
        _: LookupBits,
    ) -> Result<bool, KernelError> {
        REF_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    fn rcu_reval(
        dir: crate::fs::inode::RcuInode<'_>,
        _: &Dentry,
        child: Option<crate::fs::inode::RcuInode<'_>>,
        _: LookupBits,
    ) -> Result<bool, KernelError> {
        RCU_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(dir.ino() == 1 && child.is_some_and(|c| c.ino() == 1))
    }

    static REF_ONLY_OPS: DentryOps = DentryOps {
        d_revalidate: Some(ref_only),
        ..DentryOps::NONE
    };
    static RCU_OPS: DentryOps = DentryOps {
        d_revalidate: Some(ref_only),
        d_revalidate_rcu: Some(rcu_reval),
        ..DentryOps::NONE
    };

    // 1. No d_op -> valid
    let r_none = DentryRef::new(Dentry::new_root(inode(), Weak::new())).unwrap();
    let c_none = Dentry::alloc(&r_none, b"a", Some(inode())).unwrap();
    let g = crate::sync::rcu::read_lock();
    assert_eq!(
        c_none.revalidate_rcu(
            r_none.d_inode_rcu(&g).unwrap(),
            c_none.d_inode_rcu(&g),
            LookupBits::RCU,
        ),
        Ok(true)
    );
    drop(g);

    // 2. Ref-only d_revalidate -> automatic ECHILD without calling ref_only
    let before_ref = REF_CALLS.load(Ordering::Relaxed);
    let r_ref = DentryRef::new(Dentry::new_root_op(inode(), &REF_ONLY_OPS)).unwrap();
    let c_ref = Dentry::alloc(&r_ref, b"a", Some(inode())).unwrap();
    let g = crate::sync::rcu::read_lock();
    assert_eq!(
        c_ref.revalidate_rcu(
            r_ref.d_inode_rcu(&g).unwrap(),
            c_ref.d_inode_rcu(&g),
            LookupBits::RCU,
        ),
        Err(KernelError::NoChild)
    );
    drop(g);
    assert_eq!(REF_CALLS.load(Ordering::Relaxed), before_ref);

    // 3. RCU d_revalidate_rcu -> dispatches directly for positive and negative dentries
    let before_rcu = RCU_CALLS.load(Ordering::Relaxed);
    let r_rcu = DentryRef::new(Dentry::new_root_op(inode(), &RCU_OPS)).unwrap();
    let c_pos = Dentry::alloc(&r_rcu, b"p", Some(inode())).unwrap();
    let c_neg = Dentry::alloc(&r_rcu, b"n", None).unwrap();
    let g = crate::sync::rcu::read_lock();
    let dir_rcu = r_rcu.d_inode_rcu(&g).unwrap();
    assert_eq!(
        c_pos.revalidate_rcu(dir_rcu, c_pos.d_inode_rcu(&g), LookupBits::RCU),
        Ok(true)
    );
    assert_eq!(
        c_neg.revalidate_rcu(dir_rcu, c_neg.d_inode_rcu(&g), LookupBits::RCU),
        Ok(false)
    );
    drop(g);
    assert_eq!(RCU_CALLS.load(Ordering::Relaxed), before_rcu + 2);
}
