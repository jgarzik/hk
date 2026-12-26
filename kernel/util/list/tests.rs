use super::*;
use alloc::vec::Vec;

struct Node {
    v: u32,
    link: Link,
}
crate::adapter!(NodeA, Node, link);

fn node(v: u32) -> Arc<Node> {
    Arc::new(Node {
        v,
        link: Link::new(),
    })
}

fn vals(l: &ArcList<NodeA>) -> Vec<u32> {
    l.iter().map(|n| n.v).collect()
}

struct BNode {
    v: u32,
    link: Link,
    dropped: Option<Arc<core::sync::atomic::AtomicU32>>,
}
crate::adapter!(BNodeA, BNode, link);

impl Drop for BNode {
    fn drop(&mut self) {
        if let Some(d) = &self.dropped {
            d.fetch_add(1, Relaxed);
        }
    }
}

fn bnode(v: u32) -> Box<BNode> {
    Box::new(BNode {
        v,
        link: Link::new(),
        dropped: None,
    })
}

fn bvals(l: &BoxList<BNodeA>) -> Vec<u32> {
    l.iter().map(|n| n.v).collect()
}

struct ONode {
    v: u32,
    link: Link,
    owner: Owner,
}
crate::owned_adapter!(ONodeA, ONode, link, owner);

fn onode(v: u32) -> Arc<ONode> {
    Arc::new(ONode {
        v,
        link: Link::new(),
        owner: Owner::new(),
    })
}

/// An owned list removes and steps only from its own items
#[test]
fn owned_list_knows_its_items() {
    let (mut a, mut b) = (OwnedList::<ONodeA>::new(), OwnedList::<ONodeA>::new());
    let (x, y, z) = (onode(1), onode(2), onode(3));
    a.push_back(x.clone());
    a.push_back(y.clone());
    b.push_back(z.clone());
    assert!(b.remove(&x).is_none() && b.next(&x).is_none());
    assert_eq!(a.next(&x).map(|n| n.v), Some(2));
    assert_eq!(a.front().map(|n| n.v), Some(1));
    assert!(a.remove(&x).is_some() && a.remove(&x).is_none());
    assert_eq!(Arc::strong_count(&x), 1);
    assert!(a.next(&y).is_none() && a.len() == 1);
    b.push_back(x.clone());
    assert_eq!(b.next(&z).map(|n| n.v), Some(1));
    assert!(b.contains(&x) && !a.contains(&x) && a.contains(&y));
    assert!(x.owner.is_set());
    drop(b.remove(&x));
    assert!(!x.owner.is_set());
}

#[test]
fn box_list_remove_first_and_drain() {
    let mut l: BoxList<BNodeA> = BoxList::new();
    for v in 1..=6 {
        l.push_back(bnode(v));
    }
    assert_eq!(l.remove_first(|n| n.v % 2 == 0).map(|n| n.v), Some(2));
    assert!(l.remove_first(|n| n.v == 9).is_none());
    let mut got = Vec::new();
    // Head, middle and tail all leave in one walk
    l.drain_if(|n| n.v != 3, |n| got.push(n.v));
    assert_eq!(got, [1, 4, 5, 6]);
    assert_eq!(bvals(&l), [3]);
    // A removed entry can be queued again
    let n = l.pop_front().unwrap();
    assert!(l.is_empty());
    l.push_back(n);
    l.push_back(bnode(7));
    assert_eq!((bvals(&l), l.len()), (alloc::vec![3, 7], 2));
}

#[test]
fn box_list_drop_frees_entries() {
    let d = Arc::new(core::sync::atomic::AtomicU32::new(0));
    {
        let mut l: BoxList<BNodeA> = BoxList::new();
        for v in 0..3 {
            let mut n = bnode(v);
            n.dropped = Some(d.clone());
            l.push_back(n);
        }
    }
    assert_eq!(d.load(Relaxed), 3);
}

#[test]
fn push_remove_order() {
    let mut l: ArcList<NodeA> = ArcList::new();
    let (a, b, c) = (node(1), node(2), node(3));
    l.push_back(a.clone());
    l.push_back(b.clone());
    l.push_front(c.clone());
    assert_eq!(vals(&l), [3, 1, 2]);
    assert_eq!(Arc::strong_count(&a), 2);
    // Middle, then ends
    // SAFETY: `a` is linked on `l`.
    let got = unsafe { l.remove(&a) };
    assert!(Arc::ptr_eq(&got, &a));
    drop(got);
    assert_eq!(Arc::strong_count(&a), 1);
    assert_eq!(vals(&l), [3, 2]);
    assert_eq!(l.pop_front().map(|n| n.v), Some(3));
    assert_eq!(l.front().map(|n| n.v), Some(2));
    // SAFETY: `b` is linked on `l`.
    drop(unsafe { l.remove(&b) });
    assert!(l.is_empty() && l.front().is_none());
    // Reinsert after removal
    l.push_back(a.clone());
    assert_eq!(vals(&l), [1]);
}

#[test]
fn move_if_keeps_order_and_references() {
    let (mut l, mut m): (ArcList<NodeA>, ArcList<NodeA>) = (ArcList::new(), ArcList::new());
    let nodes: Vec<_> = (1..=5).map(node).collect();
    for n in &nodes {
        l.push_back(n.clone());
    }
    m.push_back(node(9));
    l.move_if(&mut m, |n| n.v % 2 == 1);
    assert_eq!(
        (vals(&l), vals(&m)),
        (alloc::vec![2, 4], alloc::vec![9, 1, 3, 5])
    );
    assert!(nodes.iter().all(|n| Arc::strong_count(n) == 2));
    l.move_if(&mut m, |_| true);
    assert!(l.is_empty() && l.front().is_none());
    assert_eq!(vals(&m), [9, 1, 3, 5, 2, 4]);
    // The emptied list takes entries again
    l.push_back(m.pop_back().unwrap());
    assert_eq!(vals(&l), [4]);
}

#[test]
#[should_panic(expected = "already linked")]
fn double_insert_panics() {
    let mut l: ArcList<NodeA> = ArcList::new();
    let mut m: ArcList<NodeA> = ArcList::new();
    let a = node(1);
    l.push_back(a.clone());
    m.push_back(a);
}

#[test]
fn drop_releases_entries() {
    let a = node(7);
    {
        let mut l: ArcList<NodeA> = ArcList::new();
        l.push_back(a.clone());
        assert_eq!(Arc::strong_count(&a), 2);
    }
    assert_eq!(Arc::strong_count(&a), 1);
}

struct WNode {
    v: u32,
    link: Link,
    list: *const crate::sync::Spinlock<WeakList<WNodeA>>,
}
crate::adapter!(WNodeA, WNode, link);
// SAFETY: `WNode`'s Drop unlinks it under the list's lock before
// anything else
unsafe impl WeakAdapter for WNodeA {}
// SAFETY: the tests use the list pointer only under its lock
unsafe impl Send for WNode {}
// SAFETY: as above
unsafe impl Sync for WNode {}

impl Drop for WNode {
    /// The owner's side of the contract: unlink first, under the lock
    fn drop(&mut self) {
        // SAFETY: the list outlives its nodes in the test
        let mut l = unsafe { &*self.list }.lock();
        if self.link.is_linked() {
            // SAFETY: linked only on this list
            drop(unsafe { l.remove(self) });
        }
    }
}

#[test]
fn weak_list_entries_leave_in_teardown() {
    let l = crate::sync::Spinlock::new(WeakList::<WNodeA>::new());
    let mk = |v| {
        Arc::new(WNode {
            v,
            link: Link::new(),
            list: &raw const l,
        })
    };
    let (a, b, c) = (mk(1), mk(2), mk(3));
    for n in [&a, &b, &c] {
        l.lock().push_back(n);
    }
    // The list holds no strong reference
    assert_eq!((Arc::strong_count(&a), Arc::weak_count(&a)), (1, 1));
    let vals = |l: &WeakList<WNodeA>| l.iter().map(|e| e.get().v).collect::<Vec<_>>();
    assert_eq!(vals(&l.lock()), [1, 2, 3]);
    // A walk continues after an entry it holds
    let after: Vec<u32> = {
        let g = l.lock();
        // SAFETY: `a` is linked on `l` under guard `g`.
        unsafe { g.iter_after(&a) }
            .filter_map(|e| e.upgrade())
            .map(|n| n.v)
            .collect()
    };
    assert_eq!(after, [2, 3]);
    drop(b);
    assert_eq!(vals(&l.lock()), [1, 3]);
    assert!(l.lock().iter().all(|e| e.is_live()));
    drop(a);
    drop(c);
    assert!(l.lock().is_empty());
}

#[test]
fn raw_list_stack_items() {
    let x = Node {
        v: 5,
        link: Link::new(),
    };
    let y = Node {
        v: 6,
        link: Link::new(),
    };
    let mut l: List<NodeA> = List::new();
    // SAFETY: `x` and `y` live on this stack frame and are unlinked before drop.
    unsafe {
        l.push_back(&x);
        l.push_back(&y);
    }
    assert_eq!(l.iter().map(|n| n.v).collect::<Vec<_>>(), [5, 6]);
    // SAFETY: `y` is linked on `l`.
    unsafe { l.remove(&y) };
    assert_eq!(l.len(), 1);
    // SAFETY: popped item `p` points to live stack node `x`.
    assert_eq!(l.pop_front().map(|p| unsafe { (*p).v }), Some(5));
    assert!(l.is_empty());
}

#[test]
fn append_moves_all() {
    let n = |v| Node {
        v,
        link: Link::new(),
    };
    let (a, b, c) = (n(1), n(2), n(3));
    let (mut l, mut m): (List<NodeA>, List<NodeA>) = (List::new(), List::new());
    l.append(&mut m);
    assert!(l.is_empty());
    // SAFETY: `a` and `b` live on this stack frame and are unlinked before drop.
    unsafe {
        m.push_back(&a);
        m.push_back(&b);
    }
    l.append(&mut m);
    assert!(m.is_empty() && m.front().is_none());
    // SAFETY: `c` lives on this stack frame and is unlinked before drop.
    unsafe { m.push_back(&c) };
    l.append(&mut m);
    assert_eq!(l.iter().map(|n| n.v).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(l.len(), 3);
    // SAFETY: `c` is linked on `l`.
    unsafe { l.remove(&c) };
    // SAFETY: popped items point to live stack nodes `a` and `b`.
    assert_eq!(l.pop_front().map(|p| unsafe { (*p).v }), Some(1));
    // SAFETY: popped item points to live stack node `b`.
    assert_eq!(l.pop_front().map(|p| unsafe { (*p).v }), Some(2));
    assert!(l.is_empty());
}

#[test]
fn insert_after_middle_and_tail() {
    let n = |v| Node {
        v,
        link: Link::new(),
    };
    let (a, b, c) = (n(1), n(3), n(2));
    let mut l: List<NodeA> = List::new();
    // SAFETY: `a`, `b`, `c` live on this stack frame and are drained before drop.
    unsafe {
        l.push_back(&a);
        l.insert_after(&a, &b);
        l.insert_after(&a, &c);
    }
    assert_eq!(l.iter().map(|n| n.v).collect::<Vec<_>>(), [1, 2, 3]);
    let d = n(4);
    // SAFETY: `b` is on `l`, and `d` lives until removed below.
    unsafe { l.insert_after(&b, &d) };
    assert_eq!(l.len(), 4);
    // SAFETY: `d` is linked on `l`.
    unsafe { l.remove(&d) };
    assert_eq!(l.iter().map(|n| n.v).collect::<Vec<_>>(), [1, 2, 3]);
    // The tail moved back to `b`
    let e = n(5);
    // SAFETY: `e` lives on this stack frame and is drained below.
    unsafe { l.push_back(&e) };
    assert_eq!(l.iter().map(|n| n.v).collect::<Vec<_>>(), [1, 2, 3, 5]);
    while l.pop_front().is_some() {}
}

#[test]
fn cursor_front_mut_remove_and_reset() {
    let n = |v| Node {
        v,
        link: Link::new(),
    };
    let (a, b, c, d) = (n(1), n(2), n(3), n(4));
    let mut l: List<NodeA> = List::new();
    // SAFETY: `a..=d` live on this stack frame and are unlinked before drop.
    unsafe {
        l.push_back(&a);
        l.push_back(&b);
        l.push_back(&c);
        l.push_back(&d);
    }
    let mut removed = Vec::new();
    let mut cur = l.cursor_front_mut();
    while let Some(item) = cur.current() {
        if item.v % 2 == 0 {
            let p = cur.remove_current().expect("current item");
            // SAFETY: `p` points to one of the live stack nodes `a..=d`.
            removed.push(unsafe { (*p).v });
        } else {
            cur.move_next();
        }
    }
    assert_eq!(removed, [2, 4]);
    assert!(!cur.is_list_empty());
    cur.reset();
    assert_eq!(cur.current().map(|x| x.v), Some(1));
    while cur.remove_current().is_some() {}
    assert!(cur.is_list_empty());
    assert!(cur.current().is_none());
    assert!(cur.remove_current().is_none());
}
