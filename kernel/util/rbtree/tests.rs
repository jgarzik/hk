use super::*;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// The node is on a tree (Linux !RB_EMPTY_NODE)
fn linked(n: &RbNode) -> bool {
    n.linked.load(Relaxed)
}

fn node<K, V>(k: K, v: V) -> RbTreeNode<K, V> {
    RbTreeNodeReservation::new().unwrap().into_node(k, v)
}

/// A lookup shows the entries on its search path, not the one found
#[test]
fn get_mut_visiting_path() {
    let mut t = RbTree::new();
    for k in 0..15u32 {
        assert!(t.insert(node(k, k * 10)).is_none());
    }
    let mut seen = Vec::new();
    *t.get_mut_visiting(&5, |k, _| seen.push(*k)).unwrap() += 1;
    assert_eq!(t.get(&5), Some(&51));
    assert!(!seen.contains(&5) && !seen.is_empty() && seen.len() < 5);
    // A miss shows the whole path to the empty slot
    let mut miss = Vec::new();
    assert!(t.get_mut_visiting(&99, |k, _| miss.push(*k)).is_none());
    assert_eq!(miss.last(), Some(&14));
    assert!(miss.windows(2).all(|w| w[0] < w[1]));
}

/// xorshift64: deterministic, no crates
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Check the subtree at `n` (child of `parent`) and append its keys
/// (`key` of each link) in order; its black height
fn check_sub(
    n: *mut RbLink,
    parent: *mut RbLink,
    keys: &mut Vec<u32>,
    key: &impl Fn(*mut RbLink) -> u32,
) -> usize {
    if n.is_null() {
        return 1;
    }
    // SAFETY: links of a live test tree
    unsafe {
        assert_eq!(rb_parent(n), parent, "parent pointer");
        if rb_is_red(n) {
            for c in [(*n).left, (*n).right] {
                assert!(c.is_null() || rb_is_black(c), "red-red");
            }
        }
        let lh = check_sub((*n).left, n, keys, key);
        keys.push(key(n));
        let rh = check_sub((*n).right, n, keys, key);
        assert_eq!(lh, rh, "black height");
        lh + usize::from(rb_is_black(n))
    }
}

/// The red-black invariants of the tree at `root`; its keys in order
fn check_root(root: *mut RbLink, key: impl Fn(*mut RbLink) -> u32) -> Vec<u32> {
    // SAFETY: a link of the live tree
    assert!(root.is_null() || unsafe { rb_is_black(root) }, "red root");
    let mut keys = Vec::new();
    check_sub(root, null_mut(), &mut keys, &key);
    keys
}

/// The red-black invariants; the keys in order
fn check<V>(t: &RbTree<u32, V>) -> Vec<u32> {
    // SAFETY: links of the live tree head its nodes
    let keys = check_root(t.root.node, |n| unsafe { (*n.cast::<Node<u32, V>>()).key });
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "unsorted");
    assert_eq!(keys.len(), t.len());
    keys
}

#[test]
fn random_against_btreemap() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut t = RbTree::new();
    let mut m = BTreeMap::new();
    for i in 0..40_000u64 {
        let k = rng.below(300) as u32;
        match rng.below(5) {
            0 | 1 => {
                let old = t.insert(node(k, i));
                assert_eq!(old.map(|n| n.node.value), m.insert(k, i));
            }
            2 => {
                let old = t.remove_node(&k).map(|n| n.node.value);
                assert_eq!(old, m.remove(&k));
            }
            3 => {
                if let Some(v) = t.get_mut(&k) {
                    *v += 1;
                }
                if let Some(v) = m.get_mut(&k) {
                    *v += 1;
                }
                assert_eq!(t.get(&k), m.get(&k));
            }
            _ => {
                let a: Vec<_> = t.range_from(&k).map(|(k, v)| (*k, *v)).collect();
                let b: Vec<_> = m.range(k..).map(|(k, v)| (*k, *v)).collect();
                assert_eq!(a, b);
                let p = t.before(&k).map(|(k, v)| (*k, *v));
                assert_eq!(p, m.range(..k).next_back().map(|(k, v)| (*k, *v)));
                let f = t.floor(&k).map(|(k, v)| (*k, *v));
                assert_eq!(f, m.range(..=k).next_back().map(|(k, v)| (*k, *v)));
                let a: Vec<_> = t.rev_before(&k).map(|(k, v)| (*k, *v)).collect();
                let b: Vec<_> = m.range(..k).rev().map(|(k, v)| (*k, *v)).collect();
                assert_eq!(a, b);
            }
        }
        let keys = check(&t);
        assert!(keys.iter().eq(m.keys()));
    }
}

#[test]
fn ascending_and_descending() {
    let mut t = RbTree::new();
    for k in 0..1000 {
        assert!(t.insert(node(k, ())).is_none());
    }
    for k in (1000..2000).rev() {
        assert!(t.insert(node(k, ())).is_none());
    }
    assert_eq!(check(&t), (0..2000).collect::<Vec<_>>());
    for k in (0..2000).step_by(2) {
        assert!(t.remove_node(&k).is_some());
        check(&t);
    }
    assert!(t.remove_node(&0).is_none());
    assert!(t.iter().map(|(k, _)| *k).eq((1..2000).step_by(2)));
    assert_eq!(t.last().map(|(k, _)| *k), Some(1999));
    assert_eq!(t.range_from(&1999).count(), 1);
    assert_eq!(t.range_from(&2000).count(), 0);
}

#[test]
fn empty_iter_last() {
    let mut t: RbTree<u32, u32> = RbTree::new();
    assert!(t.iter().next().is_none() && t.last().is_none());
    assert!(t.is_empty() && t.floor(&3).is_none() && t.rev_before(&3).next().is_none());
    t.insert(node(3, 30));
    assert_eq!(t.last(), Some((&3, &30)));
    assert_eq!(
        t.remove_node(&3).map(RbTreeNode::into_key_value),
        Some((3, 30))
    );
    assert!(t.iter().next().is_none());
}

#[test]
fn node_back_to_reservation() {
    let live = Rc::new(());
    let mut t = RbTree::new();
    t.insert(node(1, live.clone()));
    let r = t.remove_node(&1).expect("present").into_reservation();
    // The value was dropped; the memory takes another node
    assert_eq!(Rc::strong_count(&live), 1);
    t.insert(r.into_node(2, live.clone()));
    assert_eq!(check(&t), [2]);
    drop(t);
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
fn replace_returns_old() {
    let mut t = RbTree::new();
    for k in 0..10 {
        assert!(t.insert(node(k, k * 10)).is_none());
    }
    let old = t.insert(node(5, 555)).expect("replaced");
    assert_eq!((old.node.key, old.node.value), (5, 50));
    assert_eq!(t.get(&5), Some(&555));
    assert_eq!(t.len(), 10);
    check(&t);
    // A returned node goes back in
    assert!(t.remove_node(&5).is_some());
    assert!(t.insert(old).is_none());
    assert_eq!(t.get(&5), Some(&50));
    check(&t);
}

#[test]
fn drop_frees_all() {
    let live = Rc::new(());
    let mut rng = Rng(42);
    let mut t = RbTree::new();
    let mut out = Vec::new();
    for _ in 0..5000 {
        let k = rng.below(1000) as u32;
        if rng.below(3) == 0 {
            out.extend(t.remove_node(&k));
        } else {
            out.extend(t.insert(node(k, live.clone())));
        }
    }
    assert!(t.len() > 0);
    assert_eq!(Rc::strong_count(&live), 1 + t.len() + out.len());
    drop(t);
    drop(out);
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
fn reservation_gfp() {
    let mut t = RbTree::new();
    let r = RbTreeNodeReservation::new_gfp(Gfp::ATOMIC).unwrap();
    assert!(t.insert(r.into_node(7u32, 70u32)).is_none());
    assert_eq!(t.get(&7), Some(&70));
}

/// An intrusive item: its key, an id telling equal keys apart, and a
/// reference counting live items
#[derive(Default)]
struct It {
    key: u32,
    id: u64,
    node: RbNode,
    live: Rc<()>,
}

crate::rb_adapter!(ItA, It, node);

fn it(key: u32, id: u64, live: &Rc<()>) -> It {
    It {
        key,
        id,
        node: RbNode::new(),
        live: live.clone(),
    }
}

fn less(a: &It, b: &It) -> bool {
    a.key < b.key
}

fn kid(i: &It) -> (u32, u64) {
    (i.key, i.id)
}

/// The red-black invariants and `len`; the (key, id)s in order
fn check_rb<P: ListPtr<Target = It>>(t: &RbRoot<ItA, P>) -> Vec<(u32, u64)> {
    // SAFETY: links of the live tree head its items
    let keys = check_root(t.root.node, |n| unsafe { (*rb_item::<ItA>(n)).key });
    let v: Vec<_> = t.iter().map(kid).collect();
    assert!(keys.iter().eq(v.iter().map(|x| &x.0)));
    assert!(keys.windows(2).all(|w| w[0] <= w[1]), "unsorted");
    assert_eq!(v.len(), t.len());
    assert_eq!(t.is_empty(), v.is_empty());
    assert_eq!(t.first().map(kid), v.first().copied());
    assert_eq!(t.last().map(kid), v.last().copied());
    v
}

/// Where an insert of `k` lands in the reference: after its equals
fn ref_insert(r: &mut Vec<(u32, u64)>, k: u32, id: u64) {
    let at = r.partition_point(|x| x.0 <= k);
    r.insert(at, (k, id));
}

/// One random step at a cursor placed by `cursor_floor_mut`
fn floor_op<P: ListPtr<Target = It>>(
    t: &mut RbRoot<ItA, P>,
    r: &mut Vec<(u32, u64)>,
    rng: &mut Rng,
    mk: fn(It) -> P,
    live: &Rc<()>,
    id: &mut u64,
) {
    let k = rng.below(220) as u32;
    let at = r.partition_point(|x| x.0 <= k).checked_sub(1);
    let mut c = t.cursor_floor_mut(|i| i.key <= k);
    assert_eq!(c.current().map(kid), at.map(|a| r[a]));
    let Some(a) = at else {
        // The ghost: next is the first, prev the last
        assert_eq!(c.peek_next().map(kid), r.first().copied());
        assert!(c.remove_current().is_none());
        c.move_prev();
        assert_eq!(c.current().map(kid), r.last().copied());
        return;
    };
    match rng.below(4) {
        0 => {
            let old = c.remove_current().expect("at an item");
            assert_eq!(kid(&old), r.remove(a));
            assert!(!linked(&old.node));
            assert_eq!(c.current().map(kid), r.get(a).copied());
        }
        1 => {
            *id += 1;
            let old = c.replace_current(mk(it(r[a].0, *id, live)));
            assert_eq!(kid(&old), r[a]);
            assert!(!linked(&old.node));
            r[a].1 = *id;
            assert_eq!(c.current().map(kid), Some(r[a]));
        }
        2 => {
            let prev = a.checked_sub(1).map(|b| r[b]);
            c.move_prev();
            assert_eq!(c.current().map(kid), prev);
        }
        _ => {
            let next = r.get(a + 1).copied();
            assert_eq!(c.peek_next().map(kid), next);
            c.move_next();
            assert_eq!(c.current().map(kid), next);
        }
    }
}

/// Walk the whole tree, removing the items `id % 3 == 0` on the way
fn walk_remove<P: ListPtr<Target = It>>(t: &mut RbRoot<ItA, P>, r: &mut Vec<(u32, u64)>) {
    let mut c = t.cursor_front_mut();
    while let Some(i) = c.current() {
        if i.id % 3 == 0 {
            c.remove_current();
        } else {
            c.move_next();
        }
    }
    r.retain(|x| x.1 % 3 != 0);
}

fn random_rb<P: ListPtr<Target = It>>(mk: fn(It) -> P, seed: u64) {
    let live = Rc::new(());
    let mut rng = Rng(seed);
    let mut t: RbRoot<ItA, P> = RbRoot::new();
    let mut r = Vec::new();
    let mut id = 0;
    for _ in 0..20_000 {
        match rng.below(10) {
            0..=4 => {
                id += 1;
                let k = rng.below(200) as u32;
                t.insert_by(mk(it(k, id, &live)), less);
                ref_insert(&mut r, k, id);
            }
            5 => {
                let got = t.pop_first().map(|i| kid(&i));
                assert_eq!(got, (!r.is_empty()).then(|| r.remove(0)));
            }
            6 if rng.below(50) == 0 => walk_remove(&mut t, &mut r),
            _ => floor_op(&mut t, &mut r, &mut rng, mk, &live, &mut id),
        }
        assert_eq!(check_rb(&t), r);
        assert_eq!(Rc::strong_count(&live), 1 + r.len());
    }
    assert!(!r.is_empty());
    // Back to front
    let mut c = t.cursor_back_mut();
    for x in r.iter().rev() {
        assert_eq!(c.current().map(kid), Some(*x));
        c.move_prev();
    }
    assert!(c.current().is_none());
    drop(t);
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
fn intrusive_random_box() {
    random_rb::<Box<It>>(Box::new, 0x2545_f491_4f6c_dd1d);
}

#[test]
fn intrusive_random_arc() {
    random_rb::<Arc<It>>(Arc::new, 0x9e37_79b9_7f4a_7c15);
}

#[test]
fn intrusive_equal_keys_go_right() {
    let live = Rc::new(());
    let mut t: RbRoot<ItA, Box<It>> = RbRoot::new();
    for id in 0..100u64 {
        t.insert_by(Box::new(it((id % 3) as u32, id, &live)), less);
    }
    let v = check_rb(&t);
    for k in 0..3 {
        let ids: Vec<_> = v.iter().filter(|x| x.0 == k).map(|x| x.1).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "insertion order");
    }
    // Drained in order
    let mut out = Vec::new();
    while let Some(i) = t.pop_first() {
        out.push(kid(&i));
    }
    assert_eq!(out, v);
    assert!(t.is_empty() && t.first().is_none());
    assert!(t.cursor_front_mut().current().is_none());
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
fn intrusive_arc_shared() {
    let live = Rc::new(());
    let mut t: RbRoot<ItA, Arc<It>> = RbRoot::new();
    let items: Vec<_> = (0..50u32)
        .map(|k| Arc::new(it(k, k.into(), &live)))
        .collect();
    for i in &items {
        assert!(!linked(&i.node));
        t.insert_by(i.clone(), less);
        assert!(linked(&i.node));
    }
    check_rb(&t);
    for i in items.iter().step_by(2) {
        let p = t
            .cursor_floor_mut(|x| x.key <= i.key)
            .remove_current()
            .expect("on this tree");
        assert!(Arc::ptr_eq(&p, i) && !linked(&i.node));
    }
    assert!(check_rb(&t).iter().all(|x| x.0 % 2 == 1));
    drop(t);
    // The tree let go of every node: they go on another tree
    assert!(
        items
            .iter()
            .all(|i| !linked(&i.node) && Arc::strong_count(i) == 1)
    );
    let mut t2: RbRoot<ItA, Arc<It>> = RbRoot::default();
    for i in &items {
        t2.insert_by(i.clone(), less);
    }
    assert_eq!(check_rb(&t2).len(), 50);
}

#[test]
fn intrusive_with_current_mut() {
    let live = Rc::new(());
    let mut t: RbRoot<ItA, Box<It>> = RbRoot::new();
    for k in 0..20u32 {
        t.insert_by(Box::new(it(k, k.into(), &live)), less);
    }
    let mut c = t.cursor_floor_mut(|i| i.key <= 7);
    let old = c.with_current_mut(|i| core::mem::replace(&mut i.id, 700));
    assert_eq!(old, Some(7));
    // Overwriting the whole item leaves the tree intact
    c.with_current_mut(|i| *i = it(8, 800, &live));
    // A node moved out still claims to be linked
    c.move_next();
    let out = c
        .with_current_mut(|i| core::mem::replace(i, it(8, 888, &live)))
        .expect("at 8");
    assert!(linked(&out.node) && out.key == 8);
    drop(out);
    let v = check_rb(&t);
    assert_eq!(v[7], (8, 800));
    assert_eq!(v[8], (8, 888));
    let mut c = t.cursor_front_mut();
    c.move_prev();
    assert!(c.with_current_mut(|_| ()).is_none());
    drop(t);
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
#[should_panic(expected = "already linked")]
fn intrusive_double_insert_panics() {
    let live = Rc::new(());
    let mut t: RbRoot<ItA, Arc<It>> = RbRoot::new();
    let i = Arc::new(it(1, 1, &live));
    t.insert_by(i.clone(), less);
    t.insert_by(i, less);
}

#[test]
#[should_panic(expected = "already linked")]
fn intrusive_replace_linked_panics() {
    let live = Rc::new(());
    let mut t: RbRoot<ItA, Arc<It>> = RbRoot::new();
    let i = Arc::new(it(1, 1, &live));
    t.insert_by(i.clone(), less);
    t.insert_by(Arc::new(it(2, 2, &live)), less);
    t.cursor_back_mut().replace_current(i);
}

#[test]
fn rb_adapter_node_ptr_roundtrip() {
    let live = Rc::new(());
    let b = Box::new(it(42, 7, &live));
    let p = Box::into_raw(b);
    // SAFETY: `p` came from `Box::into_raw` and points to a live `It`
    let np = unsafe { ItA::node_ptr(p) };
    // SAFETY: `np` came from `ItA::node_ptr(p)`
    let back = unsafe { ItA::item(np) };
    assert_eq!(back, p.cast_const());
    // SAFETY: `p` came from `Box::into_raw` above
    drop(unsafe { Box::from_raw(p) });
    assert_eq!(Rc::strong_count(&live), 1);
}

#[test]
fn rb_root_cached_leftmost_fifo_and_removals() {
    let live = Rc::new(());
    let mut t: RbRootCached<ItA> = RbRootCached::new();
    assert!(t.is_empty());
    assert!(t.first().is_none());

    // Ascending, descending, and duplicate keys (FIFO on ties).
    let items: alloc::vec::Vec<_> = [50u32, 20, 40, 20, 10, 30, 10, 60]
        .into_iter()
        .enumerate()
        .map(|(idx, k)| Box::pin(it(k, idx as u64, &live)))
        .collect();
    let expected_became_first = [true, true, false, false, true, false, false, false];
    for (item, want_first) in items.iter().zip(expected_became_first) {
        // SAFETY: `item` is pinned and stays alive until removed below.
        let became = unsafe { t.insert_by(item, less) };
        assert_eq!(became, want_first);
    }
    assert!(!t.is_empty());

    // Pop in order by removing `first()` repeatedly and verifying FIFO ties.
    let mut popped = alloc::vec::Vec::new();
    while let Some(p) = t.first() {
        // SAFETY: `p` is live and linked in `t`.
        let r = unsafe { &*p };
        popped.push((r.key, r.id));
        // SAFETY: `r` is currently linked in `t`.
        unsafe { t.remove(r) };
    }
    assert_eq!(
        popped,
        alloc::vec![
            (10, 4),
            (10, 6),
            (20, 1),
            (20, 3),
            (30, 5),
            (40, 2),
            (50, 0),
            (60, 7)
        ]
    );
    assert!(t.is_empty());
    assert!(t.first().is_none());
}
