//! Red-black trees (Linux lib/rbtree.c, include/linux/rbtree.h)
//!
//! [`RbTree`] is a sorted map whose nodes the caller allocates before
//! taking the tree's lock ([`RbTreeNodeReservation`], Linux's rb_node
//! embedded in an object allocated beforehand): inserting and removing
//! allocate and free nothing, so a tree can change under a spinlock. A
//! removed node comes back to the caller, to free after the unlock. The
//! API follows Rust-for-Linux's `kernel::rbtree`.
//!
//! [`RbRoot`] is the intrusive form, as Linux uses rb_node most: the
//! item embeds an [`RbNode`] (an `skb->rbnode`), an [`RbAdapter`] (made
//! with [`rb_adapter!`]) maps between the two, and the tree owns each
//! item through a [`ListPtr`] (`Box` or `Arc`), like `util::list`'s
//! `PtrList`. The caller orders the items (`insert_by`), so keys may be
//! modular (TCP sequence numbers); a cursor walks the tree and erases or
//! replaces items on the way. Nothing allocates.
//!
//! The rebalancing core is lib/rbtree.c without the augmented
//! callbacks: [`RbLink`] is struct rb_node, its color in bit 0 of the
//! parent pointer (set and cleared with `map_addr`, so the pointer keeps
//! its provenance).

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::cmp::Ordering;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::util::error::KernelError;
use crate::util::kalloc::{box_nofail, try_box, try_box_gfp};
use crate::util::list::ListPtr;

const RED: usize = 0;
const BLACK: usize = 1;

/// A node's tree hook (Linux struct rb_node): the parent pointer with
/// the color in bit 0 (a link is pointer-aligned, so that bit is free),
/// and the children
#[repr(C)]
#[derive(Clone, Copy)]
struct RbLink {
    parent_color: *mut RbLink,
    left: *mut RbLink,
    right: *mut RbLink,
}

impl RbLink {
    const fn new() -> Self {
        Self {
            parent_color: null_mut(),
            left: null_mut(),
            right: null_mut(),
        }
    }
}

/// Linux rb_parent
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_parent(n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller
    unsafe { (*n).parent_color }.map_addr(|a| a & !BLACK)
}

/// Linux rb_is_black
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_is_black(n: *mut RbLink) -> bool {
    // SAFETY: the caller
    unsafe { (*n).parent_color }.addr() & BLACK == BLACK
}

/// Linux rb_is_red
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_is_red(n: *mut RbLink) -> bool {
    // SAFETY: the caller
    !unsafe { rb_is_black(n) }
}

/// Linux rb_set_parent: `n`'s parent is `p`, its color unchanged
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_set_parent(n: *mut RbLink, p: *mut RbLink) {
    // SAFETY: the caller
    unsafe {
        let color = (*n).parent_color.addr() & BLACK;
        (*n).parent_color = p.map_addr(|a| a | color);
    }
}

/// Linux rb_set_parent_color
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_set_parent_color(n: *mut RbLink, p: *mut RbLink, color: usize) {
    // SAFETY: the caller
    unsafe { (*n).parent_color = p.map_addr(|a| a | color) };
}

/// Linux rb_set_black
///
/// # Safety
/// `n` is a live link.
unsafe fn rb_set_black(n: *mut RbLink) {
    // SAFETY: the caller
    unsafe { (*n).parent_color = (*n).parent_color.map_addr(|a| a | BLACK) };
}

/// Linux rb_link_node: hang `node` from `parent` in the empty slot `link`
///
/// # Safety
/// `node` is a live link on no tree; `link` is the root slot of the tree
/// (with `parent` null) or an empty child slot of `parent`, a live link.
unsafe fn rb_link_node(node: *mut RbLink, parent: *mut RbLink, link: *mut *mut RbLink) {
    // SAFETY: the caller
    unsafe {
        (*node).parent_color = parent;
        (*node).left = null_mut();
        (*node).right = null_mut();
        *link = node;
    }
}

/// The in-order successor of `n` (Linux rb_next)
///
/// # Safety
/// `n` is a link of a valid tree whose links are all live.
unsafe fn rb_next(mut n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller: every link reached from `n` is live
    unsafe {
        if !(*n).right.is_null() {
            n = (*n).right;
            while !(*n).left.is_null() {
                n = (*n).left;
            }
            return n;
        }
        let mut parent = rb_parent(n);
        while !parent.is_null() && n == (*parent).right {
            n = parent;
            parent = rb_parent(n);
        }
        parent
    }
}

/// The in-order predecessor of `n` (Linux rb_prev)
///
/// # Safety
/// As [`rb_next`].
unsafe fn rb_prev(mut n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller: every link reached from `n` is live
    unsafe {
        if !(*n).left.is_null() {
            n = (*n).left;
            while !(*n).right.is_null() {
                n = (*n).right;
            }
            return n;
        }
        let mut parent = rb_parent(n);
        while !parent.is_null() && n == (*parent).left {
            n = parent;
            parent = rb_parent(n);
        }
        parent
    }
}

/// The leftmost link under `n`, or null if `n` is null (Linux rb_first)
///
/// # Safety
/// `n` is null or a link of a valid tree whose links are all live.
unsafe fn rb_first(mut n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller
    while !n.is_null() && unsafe { !(*n).left.is_null() } {
        // SAFETY: as above
        n = unsafe { (*n).left };
    }
    n
}

/// The rightmost link under `n`, or null if `n` is null (Linux rb_last)
///
/// # Safety
/// As [`rb_first`].
unsafe fn rb_last(mut n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller
    while !n.is_null() && unsafe { !(*n).right.is_null() } {
        // SAFETY: as above
        n = unsafe { (*n).right };
    }
    n
}

/// The first link in post-order under `n` (Linux rb_left_deepest_node)
///
/// # Safety
/// As [`rb_next`].
unsafe fn rb_left_deepest(mut n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller
    unsafe {
        loop {
            if !(*n).left.is_null() {
                n = (*n).left;
            } else if !(*n).right.is_null() {
                n = (*n).right;
            } else {
                return n;
            }
        }
    }
}

/// The post-order successor of `n` (Linux rb_next_postorder): `n`'s
/// children may be freed already, its parent and the parent's right
/// subtree not
///
/// # Safety
/// `n`, its ancestors and the subtrees right of it are live links of a
/// valid tree.
unsafe fn rb_next_postorder(n: *mut RbLink) -> *mut RbLink {
    // SAFETY: the caller; a freed child of `parent` is only compared
    unsafe {
        let parent = rb_parent(n);
        if !parent.is_null() && n == (*parent).left && !(*parent).right.is_null() {
            rb_left_deepest((*parent).right)
        } else {
            parent
        }
    }
}

/// A tree's root slot (Linux struct rb_root) and the rebalancing core
/// (lib/rbtree.c)
struct Root {
    node: *mut RbLink,
}

impl Root {
    /// Point the slot holding `old` (`parent`'s child, or the root if
    /// `parent` is null) at `new` (Linux __rb_change_child)
    ///
    /// # Safety
    /// `parent` is null or a live link of this tree.
    unsafe fn change_child(&mut self, old: *mut RbLink, new: *mut RbLink, parent: *mut RbLink) {
        if parent.is_null() {
            self.node = new;
            return;
        }
        // SAFETY: the caller
        unsafe {
            if (*parent).left == old {
                (*parent).left = new;
            } else {
                (*parent).right = new;
            }
        }
    }

    /// `new` takes rotated `old`'s place and color; `old` gets `color`
    /// under `new` (Linux __rb_rotate_set_parents)
    ///
    /// # Safety
    /// `old` and `new` are live links of this tree.
    unsafe fn rotate_set_parents(&mut self, old: *mut RbLink, new: *mut RbLink, color: usize) {
        // SAFETY: the caller; `old`'s parent is null or a link of this tree
        unsafe {
            let parent = rb_parent(old);
            (*new).parent_color = (*old).parent_color;
            rb_set_parent_color(old, new, color);
            self.change_child(old, new, parent);
        }
    }

    /// Rebalance after linking red `node` (Linux rb_insert_color,
    /// __rb_insert)
    ///
    /// # Safety
    /// `node` was just linked into this tree by [`rb_link_node`]; every
    /// link of the tree is live.
    unsafe fn insert_color(&mut self, mut node: *mut RbLink) {
        // SAFETY: the caller: every link reached from `node` through
        // parent and child pointers is a live link of this tree
        unsafe {
            let mut parent = rb_parent(node);
            loop {
                // Loop invariant: node is red
                if parent.is_null() {
                    // The root: the first node, or recursed at case 1
                    rb_set_parent_color(node, null_mut(), BLACK);
                    break;
                }
                if rb_is_black(parent) {
                    break;
                }
                let gparent = rb_parent(parent);
                let mut tmp = (*gparent).right;
                if parent != tmp {
                    // parent == gparent->left
                    if !tmp.is_null() && rb_is_red(tmp) {
                        // Case 1: red uncle, color flips; recurse at g
                        rb_set_parent_color(tmp, gparent, BLACK);
                        rb_set_parent_color(parent, gparent, BLACK);
                        node = gparent;
                        parent = rb_parent(node);
                        rb_set_parent_color(node, parent, RED);
                        continue;
                    }
                    tmp = (*parent).right;
                    if node == tmp {
                        // Case 2: black uncle, node a right child: left
                        // rotate at parent, then case 3
                        tmp = (*node).left;
                        (*parent).right = tmp;
                        (*node).left = parent;
                        if !tmp.is_null() {
                            rb_set_parent_color(tmp, parent, BLACK);
                        }
                        rb_set_parent_color(parent, node, RED);
                        parent = node;
                        tmp = (*node).right;
                    }
                    // Case 3: black uncle, node a left child: right
                    // rotate at gparent
                    (*gparent).left = tmp;
                    (*parent).right = gparent;
                    if !tmp.is_null() {
                        rb_set_parent_color(tmp, gparent, BLACK);
                    }
                    self.rotate_set_parents(gparent, parent, RED);
                    break;
                }
                tmp = (*gparent).left;
                if !tmp.is_null() && rb_is_red(tmp) {
                    // Case 1: color flips
                    rb_set_parent_color(tmp, gparent, BLACK);
                    rb_set_parent_color(parent, gparent, BLACK);
                    node = gparent;
                    parent = rb_parent(node);
                    rb_set_parent_color(node, parent, RED);
                    continue;
                }
                tmp = (*parent).left;
                if node == tmp {
                    // Case 2: right rotate at parent
                    tmp = (*node).right;
                    (*parent).left = tmp;
                    (*node).right = parent;
                    if !tmp.is_null() {
                        rb_set_parent_color(tmp, parent, BLACK);
                    }
                    rb_set_parent_color(parent, node, RED);
                    parent = node;
                    tmp = (*node).left;
                }
                // Case 3: left rotate at gparent
                (*gparent).right = tmp;
                (*parent).left = gparent;
                if !tmp.is_null() {
                    rb_set_parent_color(tmp, gparent, BLACK);
                }
                self.rotate_set_parents(gparent, parent, RED);
                break;
            }
        }
    }

    /// Unlink `node` (Linux rb_erase)
    ///
    /// # Safety
    /// `node` is a link of this tree; every link of the tree is live.
    unsafe fn erase(&mut self, node: *mut RbLink) {
        // SAFETY: the caller
        let rebalance = unsafe { self.erase_node(node) };
        if !rebalance.is_null() {
            // SAFETY: a link of this tree, which is valid but for the
            // black height under `rebalance`
            unsafe { self.erase_color(rebalance) };
        }
    }

    /// Unlink `node`; the parent to rebalance from, or null (Linux
    /// __rb_erase_augmented without callbacks)
    ///
    /// # Safety
    /// As [`Root::erase`].
    unsafe fn erase_node(&mut self, node: *mut RbLink) -> *mut RbLink {
        // SAFETY: the caller: every link reached from `node` is a live
        // link of this tree
        unsafe {
            let child = (*node).right;
            let mut tmp = (*node).left;
            if tmp.is_null() {
                // Case 1: at most one child (then red, and node black):
                // colors fixed here, no rebalance
                let pc = (*node).parent_color;
                let parent = pc.map_addr(|a| a & !BLACK);
                self.change_child(node, child, parent);
                if !child.is_null() {
                    (*child).parent_color = pc;
                    return null_mut();
                }
                return if pc.addr() & BLACK == BLACK {
                    parent
                } else {
                    null_mut()
                };
            }
            if child.is_null() {
                // Still case 1, the child on the left
                let pc = (*node).parent_color;
                (*tmp).parent_color = pc;
                self.change_child(node, tmp, pc.map_addr(|a| a & !BLACK));
                return null_mut();
            }
            let mut successor = child;
            let parent;
            let child2;
            tmp = (*child).left;
            if tmp.is_null() {
                // Case 2: the successor is node's right child
                parent = successor;
                child2 = (*successor).right;
            } else {
                // Case 3: the successor is leftmost under node's right
                // child
                let mut p;
                loop {
                    p = successor;
                    successor = tmp;
                    tmp = (*tmp).left;
                    if tmp.is_null() {
                        break;
                    }
                }
                parent = p;
                child2 = (*successor).right;
                (*parent).left = child2;
                (*successor).right = child;
                rb_set_parent(child, successor);
            }
            tmp = (*node).left;
            (*successor).left = tmp;
            rb_set_parent(tmp, successor);
            let pc = (*node).parent_color;
            self.change_child(node, successor, pc.map_addr(|a| a & !BLACK));
            let rebalance = if !child2.is_null() {
                rb_set_parent_color(child2, parent, BLACK);
                null_mut()
            } else if rb_is_black(successor) {
                parent
            } else {
                null_mut()
            };
            (*successor).parent_color = pc;
            rebalance
        }
    }

    /// Restore the black height after an erase left the paths through
    /// `parent`'s (null or black) child one black short (Linux
    /// ____rb_erase_color)
    ///
    /// # Safety
    /// `parent` is a link of this tree; every link of the tree is live.
    unsafe fn erase_color(&mut self, mut parent: *mut RbLink) {
        // SAFETY: the caller: every link reached from `parent` is a live
        // link of this tree; a short path's sibling is never null
        unsafe {
            let mut node: *mut RbLink = null_mut();
            loop {
                // Loop invariants: node is black (or null at first),
                // parent is not null, and the paths through node are one
                // black short
                let mut sibling = (*parent).right;
                if node != sibling {
                    // node == parent->left
                    if rb_is_red(sibling) {
                        // Case 1: left rotate at parent
                        let tmp1 = (*sibling).left;
                        (*parent).right = tmp1;
                        (*sibling).left = parent;
                        rb_set_parent_color(tmp1, parent, BLACK);
                        self.rotate_set_parents(parent, sibling, RED);
                        sibling = tmp1;
                    }
                    let mut tmp1 = (*sibling).right;
                    if tmp1.is_null() || rb_is_black(tmp1) {
                        let tmp2 = (*sibling).left;
                        if tmp2.is_null() || rb_is_black(tmp2) {
                            // Case 2: sibling color flip; recurse at a
                            // black parent
                            rb_set_parent_color(sibling, parent, RED);
                            if rb_is_red(parent) {
                                rb_set_black(parent);
                            } else {
                                node = parent;
                                parent = rb_parent(node);
                                if !parent.is_null() {
                                    continue;
                                }
                            }
                            break;
                        }
                        // Case 3: right rotate at sibling
                        tmp1 = (*tmp2).right;
                        (*sibling).left = tmp1;
                        (*tmp2).right = sibling;
                        (*parent).right = tmp2;
                        if !tmp1.is_null() {
                            rb_set_parent_color(tmp1, sibling, BLACK);
                        }
                        tmp1 = sibling;
                        sibling = tmp2;
                    }
                    // Case 4: left rotate at parent, color flips
                    let tmp2 = (*sibling).left;
                    (*parent).right = tmp2;
                    (*sibling).left = parent;
                    rb_set_parent_color(tmp1, sibling, BLACK);
                    if !tmp2.is_null() {
                        rb_set_parent(tmp2, parent);
                    }
                    self.rotate_set_parents(parent, sibling, BLACK);
                    break;
                }
                sibling = (*parent).left;
                if rb_is_red(sibling) {
                    // Case 1: right rotate at parent
                    let tmp1 = (*sibling).right;
                    (*parent).left = tmp1;
                    (*sibling).right = parent;
                    rb_set_parent_color(tmp1, parent, BLACK);
                    self.rotate_set_parents(parent, sibling, RED);
                    sibling = tmp1;
                }
                let mut tmp1 = (*sibling).left;
                if tmp1.is_null() || rb_is_black(tmp1) {
                    let tmp2 = (*sibling).right;
                    if tmp2.is_null() || rb_is_black(tmp2) {
                        // Case 2: sibling color flip
                        rb_set_parent_color(sibling, parent, RED);
                        if rb_is_red(parent) {
                            rb_set_black(parent);
                        } else {
                            node = parent;
                            parent = rb_parent(node);
                            if !parent.is_null() {
                                continue;
                            }
                        }
                        break;
                    }
                    // Case 3: left rotate at sibling
                    tmp1 = (*tmp2).left;
                    (*sibling).right = tmp1;
                    (*tmp2).left = sibling;
                    (*parent).left = tmp2;
                    if !tmp1.is_null() {
                        rb_set_parent_color(tmp1, sibling, BLACK);
                    }
                    tmp1 = sibling;
                    sibling = tmp2;
                }
                // Case 4: right rotate at parent, color flips
                let tmp2 = (*sibling).right;
                (*parent).left = tmp2;
                (*sibling).right = parent;
                rb_set_parent_color(tmp1, sibling, BLACK);
                if !tmp2.is_null() {
                    rb_set_parent(tmp2, parent);
                }
                self.rotate_set_parents(parent, sibling, BLACK);
                break;
            }
        }
    }

    /// `new` takes `victim`'s place, position and color (Linux
    /// rb_replace_node)
    ///
    /// # Safety
    /// `victim` is a link of this tree, every link of which is live;
    /// `new` is a live link on no tree.
    unsafe fn replace(&mut self, victim: *mut RbLink, new: *mut RbLink) {
        // SAFETY: the caller
        unsafe {
            let parent = rb_parent(victim);
            (*new).parent_color = (*victim).parent_color;
            (*new).left = (*victim).left;
            (*new).right = (*victim).right;
            if !(*victim).left.is_null() {
                rb_set_parent((*victim).left, new);
            }
            if !(*victim).right.is_null() {
                rb_set_parent((*victim).right, new);
            }
            self.change_child(victim, new, parent);
        }
    }
}

/// A tree node: the link first, so a link pointer is its node's
#[repr(C)]
struct Node<K, V> {
    link: RbLink,
    key: K,
    value: V,
}

/// A sorted map of preallocated nodes (Linux struct rb_root; the
/// Rust-for-Linux `RBTree`)
///
/// # Invariants
/// `root.node` is null or the root of a valid red-black tree of `len`
/// links (parent pointers and colors as Linux keeps them). Each link is
/// the `link` field, at offset 0, of a `Node<K, V>` leaked from a `Box`
/// and owned by this tree alone. In order, the keys ascend (if `K`'s
/// `Ord` is consistent; memory safety does not depend on it).
pub struct RbTree<K, V> {
    root: Root,
    len: usize,
    /// It owns and drops `Box<Node<K, V>>`s
    _own: PhantomData<Box<Node<K, V>>>,
}

// SAFETY: the tree owns its nodes and only it reaches them (type
// invariant): Send as the `K`s and `V`s it holds, as a BTreeMap
unsafe impl<K: Send, V: Send> Send for RbTree<K, V> {}
// SAFETY: `&RbTree` hands out only `&K` and `&V`: Sync as a BTreeMap
unsafe impl<K: Sync, V: Sync> Sync for RbTree<K, V> {}

impl<K, V> Default for RbTree<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> RbTree<K, V> {
    pub const fn new() -> Self {
        // INVARIANT: the empty tree
        Self {
            root: Root { node: null_mut() },
            len: 0,
            _own: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The entries in order (Linux rb_first + rb_next)
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            // SAFETY: the tree's links are live (type invariant)
            cur: unsafe { rb_first(self.root.node) },
            _t: PhantomData,
        }
    }

    /// The entry with the greatest key (Linux rb_last)
    pub fn last(&self) -> Option<(&K, &V)> {
        // SAFETY: the tree's links are live (type invariant)
        let n = unsafe { rb_last(self.root.node) };
        if n.is_null() {
            return None;
        }
        // SAFETY: a link of this tree heads a live node (type invariant),
        // borrowed with the tree
        let node = unsafe { &*n.cast::<Node<K, V>>() };
        Some((&node.key, &node.value))
    }
}

impl<K: Ord, V> RbTree<K, V> {
    /// The link of `key`'s node, or null
    fn find(&self, key: &K) -> *mut RbLink {
        let mut n = self.root.node;
        while !n.is_null() {
            // SAFETY: a link of this tree heads a live node (type
            // invariant)
            let node = unsafe { &*n.cast::<Node<K, V>>() };
            n = match key.cmp(&node.key) {
                Ordering::Less => node.link.left,
                Ordering::Greater => node.link.right,
                Ordering::Equal => break,
            };
        }
        n
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        let n = self.find(key);
        // SAFETY: a non-null result heads a live node of this tree (type
        // invariant), borrowed with the tree
        (!n.is_null()).then(|| unsafe { &(*n.cast::<Node<K, V>>()).value })
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let n = self.find(key);
        // SAFETY: as in `get`; the tree, and so the node, is borrowed
        // mutably
        (!n.is_null()).then(|| unsafe { &mut (*n.cast::<Node<K, V>>()).value })
    }

    /// Insert `node`, allocating nothing; the node it replaces (same
    /// key), if any
    pub fn insert(&mut self, node: RbTreeNode<K, V>) -> Option<RbTreeNode<K, V>> {
        let new = Box::into_raw(node.node);
        let link = new.cast::<RbLink>();
        let mut parent = null_mut();
        let mut slot: *mut *mut RbLink = &raw mut self.root.node;
        // SAFETY: `new` is a node of ours, on no tree; `slot` is the root
        // slot or a child slot of a live link of this tree, each heading
        // a live node (type invariant)
        unsafe {
            while !(*slot).is_null() {
                parent = *slot;
                let cur = parent.cast::<Node<K, V>>();
                slot = match (*new).key.cmp(&(*cur).key) {
                    Ordering::Less => &raw mut (*parent).left,
                    Ordering::Greater => &raw mut (*parent).right,
                    Ordering::Equal => {
                        // INVARIANT: `new` takes `cur`'s place, with an
                        // equal key; `cur` leaves the tree to its box
                        self.root.replace(parent, link);
                        return Some(RbTreeNode {
                            node: Box::from_raw(cur),
                        });
                    }
                };
            }
            rb_link_node(link, parent, slot);
            self.root.insert_color(link);
        }
        // INVARIANT: one more link, owned by the tree (from the box)
        self.len += 1;
        None
    }

    /// Unlink `key`'s node and hand it back (to free after the unlock)
    pub fn remove_node(&mut self, key: &K) -> Option<RbTreeNode<K, V>> {
        let n = self.find(key);
        if n.is_null() {
            return None;
        }
        // SAFETY: `n` is a link of this tree (type invariant)
        unsafe { self.root.erase(n) };
        // INVARIANT: `n` is off the tree; its node goes back to a box
        self.len -= 1;
        // SAFETY: `n` heads a node leaked from a `Box` (type invariant),
        // which nothing reaches now that it is off the tree
        let node = unsafe { Box::from_raw(n.cast::<Node<K, V>>()) };
        Some(RbTreeNode { node })
    }

    /// `key`'s value, mutably, after showing `visit` every other entry
    /// the search passes on its way down from the root (Linux
    /// inetpeer.c lookup(), which gathers its gc_stack on that path)
    pub fn get_mut_visiting(&mut self, key: &K, mut visit: impl FnMut(&K, &V)) -> Option<&mut V> {
        let mut n = self.root.node;
        while !n.is_null() {
            // SAFETY: a link of this tree heads a live node (type
            // invariant); the borrow ends in this iteration
            let node = unsafe { &*n.cast::<Node<K, V>>() };
            n = match key.cmp(&node.key) {
                Ordering::Less => node.link.left,
                Ordering::Greater => node.link.right,
                Ordering::Equal => break,
            };
            visit(&node.key, &node.value);
        }
        // SAFETY: null or a link of this tree heading a live node, whose
        // tree is borrowed mutably; no other borrow of it is live
        (!n.is_null()).then(|| unsafe { &mut (*n.cast::<Node<K, V>>()).value })
    }

    /// The entries with keys from `key` up, in order (BTreeMap
    /// `range(key..)`; Rust-for-Linux `cursor_lower_bound`)
    pub fn range_from(&self, key: &K) -> Iter<'_, K, V> {
        let (mut n, mut first) = (self.root.node, null_mut());
        while !n.is_null() {
            // SAFETY: a link of this tree heads a live node (type
            // invariant)
            let node = unsafe { &*n.cast::<Node<K, V>>() };
            if *key <= node.key {
                first = n;
                n = node.link.left;
            } else {
                n = node.link.right;
            }
        }
        Iter {
            cur: first,
            _t: PhantomData,
        }
    }

    /// The link of the greatest key below `key`, or at it too (`incl`);
    /// null if there is none. One descent.
    fn last_below(&self, key: &K, incl: bool) -> *mut RbLink {
        let (mut n, mut found) = (self.root.node, null_mut());
        while !n.is_null() {
            // SAFETY: a link of this tree heads a live node (type
            // invariant)
            let node = unsafe { &*n.cast::<Node<K, V>>() };
            if node.key < *key || (incl && node.key == *key) {
                found = n;
                n = node.link.right;
            } else {
                n = node.link.left;
            }
        }
        found
    }

    /// The entry at `l`, borrowed with the tree; None for null
    ///
    /// # Safety
    /// `l` is null or a link of this tree.
    unsafe fn entry(&self, l: *mut RbLink) -> Option<(&K, &V)> {
        if l.is_null() {
            return None;
        }
        // SAFETY: the caller: a link of this tree heads a live node
        // (type invariant), borrowed with the tree
        let node = unsafe { &*l.cast::<Node<K, V>>() };
        Some((&node.key, &node.value))
    }

    /// The entry with the greatest key below `key` (BTreeMap
    /// `range(..key).next_back()`; Rust-for-Linux `cursor_lower_bound`
    /// then prev): one descent
    pub fn before(&self, key: &K) -> Option<(&K, &V)> {
        // SAFETY: null or a link of this tree
        unsafe { self.entry(self.last_below(key, false)) }
    }

    /// The entry with the greatest key at or below `key` (BTreeMap
    /// `range(..=key).next_back()`): one descent
    pub fn floor(&self, key: &K) -> Option<(&K, &V)> {
        // SAFETY: null or a link of this tree
        unsafe { self.entry(self.last_below(key, true)) }
    }

    /// The entries with keys below `key`, from the greatest down
    /// (BTreeMap `range(..key).rev()`; Linux rb_prev)
    pub fn rev_before(&self, key: &K) -> RevIter<'_, K, V> {
        RevIter {
            cur: self.last_below(key, false),
            _t: PhantomData,
        }
    }
}

impl<K, V> Drop for RbTree<K, V> {
    /// Free every node, each after its children (Linux
    /// rbtree_postorder_for_each_entry_safe)
    fn drop(&mut self) {
        let mut n = self.root.node;
        if !n.is_null() {
            // SAFETY: the tree's links are live (type invariant)
            n = unsafe { rb_left_deepest(n) };
        }
        while !n.is_null() {
            // SAFETY: in post-order, `n`, its ancestors and the subtrees
            // right of it are not freed yet
            let next = unsafe { rb_next_postorder(n) };
            // SAFETY: `n` heads a node leaked from a `Box` (type
            // invariant), and the walk never reads it again
            drop(unsafe { Box::from_raw(n.cast::<Node<K, V>>()) });
            n = next;
        }
    }
}

/// In-order iterator over an [`RbTree`]'s entries
pub struct Iter<'a, K, V> {
    cur: *mut RbLink,
    _t: PhantomData<&'a RbTree<K, V>>,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur.is_null() {
            return None;
        }
        // SAFETY: a link of the borrowed tree heads a live node (its type
        // invariant), which lives while the tree is borrowed
        let node = unsafe { &*self.cur.cast::<Node<K, V>>() };
        // SAFETY: as above: the tree's links are live
        self.cur = unsafe { rb_next(self.cur) };
        Some((&node.key, &node.value))
    }
}

/// Iterator over an [`RbTree`]'s entries from one down, in descending
/// key order
pub struct RevIter<'a, K, V> {
    cur: *mut RbLink,
    _t: PhantomData<&'a RbTree<K, V>>,
}

impl<'a, K, V> Iterator for RevIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur.is_null() {
            return None;
        }
        // SAFETY: a link of the borrowed tree heads a live node (its type
        // invariant), which lives while the tree is borrowed
        let node = unsafe { &*self.cur.cast::<Node<K, V>>() };
        // SAFETY: as above: the tree's links are live
        self.cur = unsafe { rb_prev(self.cur) };
        Some((&node.key, &node.value))
    }
}

/// Memory for one node, allocated before the tree's lock is taken
/// (Rust-for-Linux `RBTreeNodeReservation`)
pub struct RbTreeNodeReservation<K, V> {
    node: Box<MaybeUninit<Node<K, V>>>,
}

// SAFETY: it owns its memory alone and holds no initialized link, key
// or value: Send and Sync as a `Box` of the node would be
unsafe impl<K: Send, V: Send> Send for RbTreeNodeReservation<K, V> {}
// SAFETY: as above; `&self` gives nothing out
unsafe impl<K: Sync, V: Sync> Sync for RbTreeNodeReservation<K, V> {}

impl<K, V> RbTreeNodeReservation<K, V> {
    /// ENOMEM if it cannot be had
    pub fn new() -> Result<Self, KernelError> {
        Ok(Self {
            node: try_box(MaybeUninit::uninit())?,
        })
    }

    /// As [`RbTreeNodeReservation::new`], with `gfp` named (Linux
    /// kmalloc(size, GFP_ATOMIC) in atomic context)
    pub fn new_gfp(gfp: Gfp) -> Result<Self, KernelError> {
        Ok(Self {
            node: try_box_gfp(MaybeUninit::uninit(), gfp)?,
        })
    }

    /// Infallible: see `kalloc::box_nofail`
    #[track_caller]
    pub fn new_nofail() -> Self {
        Self {
            node: box_nofail(MaybeUninit::uninit()),
        }
    }

    /// The node for `key` and `value`, allocating nothing
    pub fn into_node(self, key: K, value: V) -> RbTreeNode<K, V> {
        let node = Node {
            link: RbLink::new(),
            key,
            value,
        };
        RbTreeNode {
            node: Box::write(self.node, node),
        }
    }
}

/// A node off any tree, for [`RbTree::insert`] or back from
/// [`RbTree::remove_node`] (Rust-for-Linux `RBTreeNode`)
pub struct RbTreeNode<K, V> {
    node: Box<Node<K, V>>,
}

impl<K, V> RbTreeNode<K, V> {
    /// The key and value, freeing the node
    pub fn into_key_value(self) -> (K, V) {
        let n = *self.node;
        (n.key, n.value)
    }

    /// Drop the key and value and keep the memory for another node
    /// (Rust-for-Linux `into_reservation`)
    pub fn into_reservation(self) -> RbTreeNodeReservation<K, V> {
        let p = Box::into_raw(self.node);
        // SAFETY: `p` is a live, initialized node from the box; its key
        // is dropped once and not read again
        unsafe { core::ptr::drop_in_place(&raw mut (*p).key) };
        // SAFETY: as above, for the value
        unsafe { core::ptr::drop_in_place(&raw mut (*p).value) };
        // SAFETY: the box's allocation, whose contents are now treated
        // as uninitialized (`MaybeUninit<Node>` has `Node`'s layout)
        let node = unsafe { Box::from_raw(p.cast::<MaybeUninit<Node<K, V>>>()) };
        RbTreeNodeReservation { node }
    }
}

/// The tree hook embedded in an item (Linux struct rb_node inside the
/// item, e.g. `skb->rbnode`)
///
/// # Invariants
/// `linked` is true exactly while the node is on an [`RbRoot`] or
/// claimed by an insert into one; `link` is read and written only by
/// that tree, through its owner's `&RbRoot` (reads) or `&mut RbRoot`.
#[repr(C)]
pub struct RbNode {
    /// First, so a link pointer is its node's
    link: UnsafeCell<RbLink>,
    linked: AtomicBool,
}

// SAFETY: `link` is only touched by the one tree the node is on, under
// that tree's borrow (type invariant), and `linked` is atomic: an item
// embedding a node stays Send
unsafe impl Send for RbNode {}
// SAFETY: as above: `&RbNode` alone reads only `linked`
unsafe impl Sync for RbNode {}

impl Default for RbNode {
    fn default() -> Self {
        Self::new()
    }
}

impl RbNode {
    pub const fn new() -> Self {
        // INVARIANT: on no tree
        Self {
            link: UnsafeCell::new(RbLink::new()),
            linked: AtomicBool::new(false),
        }
    }

    /// Claim the node for an insert: false if it is on a tree or being
    /// inserted (two trees under different locks cannot both win).
    /// Acquire pairs with `release`: the last tree's accesses to `link`
    /// happen before the next one's.
    fn claim(&self) -> bool {
        self.linked
            .compare_exchange(false, true, core::sync::atomic::Ordering::Acquire, Relaxed)
            .is_ok()
    }

    /// Mark the node free again (Linux RB_CLEAR_NODE)
    ///
    /// # Safety
    /// No tree holds it, and its last tree touches `link` no more.
    unsafe fn release(&self) {
        self.linked
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Maps a tree's items to their [`RbNode`] and back
///
/// # Safety
/// `node`, `node_ptr`, and `item` name the same field:
/// `item(node_ptr(x)) == x`, and `node_ptr` and `item` only offset the
/// pointer they are given (no reference is formed), so each result reaches
/// what its argument reached.
pub unsafe trait RbAdapter {
    type Item;
    fn node(item: &Self::Item) -> &RbNode;
    /// The node of the item at `item`: what a tree stores, so the pointer
    /// [`RbAdapter::item`] steps back to is the one it was given
    ///
    /// # Safety
    /// `item` points to a live `Item`.
    unsafe fn node_ptr(item: *const Self::Item) -> *const RbNode;
    /// # Safety
    /// `node` is the node of a live `Item`.
    unsafe fn item(node: *const RbNode) -> *const Self::Item;
}

/// `rb_adapter!(vis Name, Type, field)`: an [`RbAdapter`] for
/// `Type.field` (a nested `a.b` field too)
#[macro_export]
macro_rules! rb_adapter {
    ($vis:vis $name:ident, $t:ty, $($field:ident).+) => {
        $vis struct $name;
        // SAFETY: offset_of! gives the field's place in the item
        unsafe impl $crate::util::rbtree::RbAdapter for $name {
            type Item = $t;
            fn node(item: &$t) -> &$crate::util::rbtree::RbNode {
                &item.$($field).+
            }
            unsafe fn node_ptr(item: *const $t) -> *const $crate::util::rbtree::RbNode {
                // SAFETY: the caller passes a live item; a place projection, no reference
                unsafe { &raw const (*item).$($field).+ }
            }
            unsafe fn item(node: *const $crate::util::rbtree::RbNode) -> *const $t {
                // SAFETY: the caller passes a node inside a live item
                unsafe { node.cast::<u8>().sub(core::mem::offset_of!($t, $($field).+)).cast::<$t>() }
            }
        }
    };
}

/// The `RbLink` pointer of `item`, projected without forming any reference so
/// the stored pointer keeps the item's provenance (including mutable
/// provenance for `Box<A::Item>` in `with_current_mut`).
///
/// # Safety
/// `item` points to a live `A::Item`.
unsafe fn rb_link<A: RbAdapter>(item: *const A::Item) -> *mut RbLink {
    // SAFETY: `item` is live (caller); place projection to `RbNode`, then
    // `UnsafeCell::raw_get` to its `RbLink` at offset 0 (no reference formed)
    unsafe {
        let node = A::node_ptr(item);
        UnsafeCell::raw_get(&raw const (*node).link)
    }
}

/// The item whose node's link is `l`
///
/// # Safety
/// `l` is the link of the node of a live `A::Item` (from [`rb_link`]).
unsafe fn rb_item<A: RbAdapter>(l: *mut RbLink) -> *const A::Item {
    // SAFETY: the caller; the link is at offset 0 of its node
    unsafe { A::item(l.cast_const().cast::<RbNode>()) }
}

/// A red-black tree of items linked through their embedded [`RbNode`]
/// (Linux struct rb_root of e.g. sk_buffs, `tp->out_of_order_queue`),
/// owning each through `P` (`Box`: the item; `Arc`: one reference).
/// The caller orders it: [`RbRoot::insert_by`] takes the comparison.
/// Nothing allocates, so it can change under a spinlock.
///
/// # Invariants
/// `root.node` is null or the root of a valid red-black tree of `len`
/// links (as [`RbTree`] keeps them). Each link is the `link` of the
/// claimed [`RbNode`] (`A::node`) of an item inserted with
/// `P::into_raw`, owned by this tree until it leaves through
/// `P::from_raw`.
pub struct RbRoot<A: RbAdapter, P: ListPtr<Target = A::Item>> {
    root: Root,
    len: usize,
    _a: PhantomData<fn() -> A>,
    /// It drops `P`s wherever it goes
    _own: PhantomData<P>,
}

// SAFETY: the tree owns its `P`s and only it reaches their nodes (type
// invariant): Send as the `P`s are
unsafe impl<A: RbAdapter, P: ListPtr<Target = A::Item> + Send> Send for RbRoot<A, P> {}
// SAFETY: `&RbRoot` hands out only `&A::Item`, which `P: Sync` allows
// (`Box<T>`: `T: Sync`; `Arc<T>`: `T: Send + Sync`)
unsafe impl<A: RbAdapter, P: ListPtr<Target = A::Item> + Sync> Sync for RbRoot<A, P> {}

impl<A: RbAdapter, P: ListPtr<Target = A::Item>> Default for RbRoot<A, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: RbAdapter, P: ListPtr<Target = A::Item>> RbRoot<A, P> {
    pub const fn new() -> Self {
        // INVARIANT: the empty tree
        Self {
            root: Root { node: null_mut() },
            len: 0,
            _a: PhantomData,
            _own: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The item at `l`, borrowed with the tree; None for null
    ///
    /// # Safety
    /// `l` is null or a link of this tree.
    unsafe fn get(&self, l: *mut RbLink) -> Option<&A::Item> {
        // SAFETY: the caller: a link of this tree heads a live item it
        // owns (type invariant), borrowed with it
        (!l.is_null()).then(|| unsafe { &*rb_item::<A>(l) })
    }

    /// The first item in order (Linux rb_first)
    pub fn first(&self) -> Option<&A::Item> {
        // SAFETY: the tree's links are live (type invariant)
        let l = unsafe { rb_first(self.root.node) };
        // SAFETY: null or a link of this tree
        unsafe { self.get(l) }
    }

    /// The last item in order (Linux rb_last)
    pub fn last(&self) -> Option<&A::Item> {
        // SAFETY: the tree's links are live (type invariant)
        let l = unsafe { rb_last(self.root.node) };
        // SAFETY: null or a link of this tree
        unsafe { self.get(l) }
    }

    /// The items in order (Linux rb_first + rb_next)
    pub fn iter(&self) -> RbIter<'_, A> {
        RbIter {
            // SAFETY: the tree's links are live (type invariant)
            cur: unsafe { rb_first(self.root.node) },
            _t: PhantomData,
        }
    }

    /// The empty slot `new` hangs from, and its parent: left of every
    /// item it is `less` than, else right (after its equals)
    fn slot(
        &mut self,
        new: &A::Item,
        less: impl Fn(&A::Item, &A::Item) -> bool,
    ) -> (*mut RbLink, *mut *mut RbLink) {
        let mut parent = null_mut();
        let mut slot: *mut *mut RbLink = &raw mut self.root.node;
        loop {
            // SAFETY: the root slot or a child slot of a live link of
            // this tree (type invariant)
            let cur = unsafe { *slot };
            if cur.is_null() {
                return (parent, slot);
            }
            parent = cur;
            // SAFETY: a link of this tree
            let item = unsafe { self.get(cur) }.expect("non-null");
            slot = if less(new, item) {
                // SAFETY: `cur` is a live link of this tree
                unsafe { &raw mut (*cur).left }
            } else {
                // SAFETY: as above
                unsafe { &raw mut (*cur).right }
            };
        }
    }

    /// Insert `item` in the order `less` gives (`less(a, b)`: a goes
    /// before b), after any equal ones; allocates nothing (Linux
    /// rb_link_node + rb_insert_color after the caller's walk, e.g.
    /// tcp_data_queue_ofo's `before(seq, TCP_SKB_CB(skb1)->seq)`).
    /// Panics if the item is on a tree.
    pub fn insert_by(&mut self, item: P, less: impl Fn(&A::Item, &A::Item) -> bool) {
        let (parent, slot) = self.slot(&item, less);
        assert!(A::node(&item).claim(), "rbtree: item already linked");
        let p = P::into_raw(item);
        // SAFETY: live while the tree owns it (from into_raw); place
        // projection preserves `P::into_raw` provenance
        let l = unsafe { rb_link::<A>(p) };
        // SAFETY: `l` is claimed for this insert and on no tree; `slot`
        // is an empty slot of this tree hanging from `parent`, unchanged
        // since the walk
        unsafe { rb_link_node(l, parent, slot) };
        // SAFETY: just linked; every link of the tree is live
        unsafe { self.root.insert_color(l) };
        // INVARIANT: one more link, claimed, owned through into_raw
        self.len += 1;
    }

    /// Unlink `l` and hand back the tree's pointer to its item (Linux
    /// rb_erase)
    ///
    /// # Safety
    /// `l` is a link of this tree.
    unsafe fn unlink(&mut self, l: *mut RbLink) -> P {
        // SAFETY: the caller; the tree's links are live (type invariant)
        unsafe { self.root.erase(l) };
        // INVARIANT: off the tree; its pointer goes back to the caller
        self.len -= 1;
        // SAFETY: the link of a live item's node (type invariant)
        let p = unsafe { rb_item::<A>(l) };
        // SAFETY: no tree holds it, and this one is done with it
        unsafe { (*A::node_ptr(p)).release() };
        // SAFETY: inserted with into_raw (type invariant), taken back once
        unsafe { P::from_raw(p) }
    }

    /// Remove and return the first item (Linux rb_first + rb_erase, to
    /// drain: skb_rbtree_purge)
    pub fn pop_first(&mut self) -> Option<P> {
        // SAFETY: the tree's links are live (type invariant)
        let l = unsafe { rb_first(self.root.node) };
        // SAFETY: a link of this tree
        (!l.is_null()).then(|| unsafe { self.unlink(l) })
    }

    fn cursor(&mut self, cur: *mut RbLink) -> RbCursorMut<'_, A, P> {
        RbCursorMut { tree: self, cur }
    }

    /// A cursor at the first item (the ghost if empty)
    pub fn cursor_front_mut(&mut self) -> RbCursorMut<'_, A, P> {
        // SAFETY: the tree's links are live (type invariant)
        let l = unsafe { rb_first(self.root.node) };
        // INVARIANT: null or a link of this tree
        self.cursor(l)
    }

    /// A cursor at the last item (the ghost if empty)
    pub fn cursor_back_mut(&mut self) -> RbCursorMut<'_, A, P> {
        // SAFETY: the tree's links are live (type invariant)
        let l = unsafe { rb_last(self.root.node) };
        // INVARIANT: null or a link of this tree
        self.cursor(l)
    }

    /// A cursor at the last item for which `at_or_before` holds (the
    /// ghost if none), where `at_or_before` holds for a prefix of the
    /// order: the greatest item at or before a key, as
    /// tcp_data_queue_ofo looks for the skb whose seq is the greatest
    /// not after the new one's (`|s| !after(s.seq, seq)`). O(log n).
    pub fn cursor_floor_mut(
        &mut self,
        at_or_before: impl Fn(&A::Item) -> bool,
    ) -> RbCursorMut<'_, A, P> {
        let (mut n, mut best) = (self.root.node, null_mut());
        while !n.is_null() {
            // SAFETY: a link of this tree
            let item = unsafe { self.get(n) }.expect("non-null");
            let right = at_or_before(item);
            if right {
                best = n;
            }
            // SAFETY: `n` is a live link of this tree
            n = unsafe { if right { (*n).right } else { (*n).left } };
        }
        // INVARIANT: null or a link of this tree
        self.cursor(best)
    }
}

impl<A: RbAdapter, P: ListPtr<Target = A::Item>> Drop for RbRoot<A, P> {
    /// Drop every item's pointer, each after its children (Linux
    /// rbtree_postorder_for_each_entry_safe)
    fn drop(&mut self) {
        let mut n = self.root.node;
        if !n.is_null() {
            // SAFETY: the tree's links are live (type invariant)
            n = unsafe { rb_left_deepest(n) };
        }
        while !n.is_null() {
            // SAFETY: in post-order, `n`, its ancestors and the subtrees
            // right of it are still on the tree; released nodes are
            // never read again
            let next = unsafe { rb_next_postorder(n) };
            // SAFETY: the link of a live item's node (type invariant)
            let p = unsafe { rb_item::<A>(n) };
            // SAFETY: the walk is done with `n`; the tree goes away
            unsafe { (*A::node_ptr(p)).release() };
            // SAFETY: inserted with into_raw (type invariant), taken back
            // once
            drop(unsafe { P::from_raw(p) });
            n = next;
        }
    }
}

/// In-order iterator over an [`RbRoot`]'s items
pub struct RbIter<'a, A: RbAdapter> {
    cur: *mut RbLink,
    _t: PhantomData<&'a A::Item>,
}

impl<'a, A: RbAdapter> Iterator for RbIter<'a, A> {
    type Item = &'a A::Item;

    fn next(&mut self) -> Option<&'a A::Item> {
        if self.cur.is_null() {
            return None;
        }
        // SAFETY: a link of the borrowed tree heads a live item it owns
        // (its type invariant), live while the tree is borrowed
        let item = unsafe { &*rb_item::<A>(self.cur) };
        // SAFETY: as above: the tree's links are live
        self.cur = unsafe { rb_next(self.cur) };
        Some(item)
    }
}

/// A position in an [`RbRoot`] that can erase or replace the item it is
/// at, Linux style (rb_erase/rb_replace_node while walking with
/// rb_next/rb_prev). Besides the items there is one "ghost" position,
/// past both ends: stepping forward from it goes to the first item,
/// back to the last.
///
/// # Invariants
/// `cur` is null (the ghost) or a link of `tree`.
pub struct RbCursorMut<'a, A: RbAdapter, P: ListPtr<Target = A::Item>> {
    tree: &'a mut RbRoot<A, P>,
    cur: *mut RbLink,
}

impl<A: RbAdapter, P: ListPtr<Target = A::Item>> RbCursorMut<'_, A, P> {
    /// The link after `cur` (the first after the ghost; the ghost after
    /// the last)
    fn next_link(&self) -> *mut RbLink {
        if self.cur.is_null() {
            // SAFETY: the tree's links are live (its type invariant)
            unsafe { rb_first(self.tree.root.node) }
        } else {
            // SAFETY: `cur` is a link of the tree (type invariant)
            unsafe { rb_next(self.cur) }
        }
    }

    /// The link before `cur` (the last before the ghost)
    fn prev_link(&self) -> *mut RbLink {
        if self.cur.is_null() {
            // SAFETY: the tree's links are live (its type invariant)
            unsafe { rb_last(self.tree.root.node) }
        } else {
            // SAFETY: `cur` is a link of the tree (type invariant)
            unsafe { rb_prev(self.cur) }
        }
    }

    /// The item at the cursor; None at the ghost
    pub fn current(&self) -> Option<&A::Item> {
        // SAFETY: null or a link of the tree (type invariant)
        unsafe { self.tree.get(self.cur) }
    }

    /// The item after the cursor (Linux rb_next), without moving
    pub fn peek_next(&self) -> Option<&A::Item> {
        let l = self.next_link();
        // SAFETY: null or a link of the tree
        unsafe { self.tree.get(l) }
    }

    /// Step to the next item (Linux rb_next)
    pub fn move_next(&mut self) {
        // INVARIANT: null or a link of the tree
        self.cur = self.next_link();
    }

    /// Step to the previous item (Linux rb_prev)
    pub fn move_prev(&mut self) {
        // INVARIANT: null or a link of the tree
        self.cur = self.prev_link();
    }

    /// Unlink the current item and hand back the tree's pointer; the
    /// cursor moves to its successor (Linux rb_next, then rb_erase).
    /// None at the ghost.
    pub fn remove_current(&mut self) -> Option<P> {
        if self.cur.is_null() {
            return None;
        }
        let (l, next) = (self.cur, self.next_link());
        // INVARIANT: the successor stays on the tree
        self.cur = next;
        // SAFETY: a link of the tree (type invariant)
        Some(unsafe { self.tree.unlink(l) })
    }

    /// Put `new` in the current item's place and color, and hand back
    /// the tree's pointer to the old one; the cursor stays at `new`
    /// (Linux rb_replace_node). The caller keeps the order: `new` sorts
    /// where the old item did. Panics at the ghost or if `new` is on a
    /// tree.
    pub fn replace_current(&mut self, new: P) -> P {
        let old = self.cur;
        assert!(!old.is_null(), "rbtree: replace at the ghost");
        assert!(A::node(&new).claim(), "rbtree: item already linked");
        let p = P::into_raw(new);
        // SAFETY: live while the tree owns it (from into_raw); place
        // projection preserves `P::into_raw` provenance
        let l = unsafe { rb_link::<A>(p) };
        // SAFETY: `old` is a link of the tree (type invariant), `l` a
        // claimed link on no tree
        unsafe { self.tree.root.replace(old, l) };
        // INVARIANT: `l` holds `old`'s place, owned through into_raw
        self.cur = l;
        // SAFETY: `old` is off the tree, its item live (type invariant)
        let q = unsafe { rb_item::<A>(old) };
        // SAFETY: no tree holds it, and this one is done with it
        unsafe { (*A::node_ptr(q)).release() };
        // SAFETY: inserted with into_raw (type invariant), taken back once
        unsafe { P::from_raw(q) }
    }
}

/// Puts a node's tree state back after its item was lent out mutably,
/// even if the borrower unwinds
struct Relink<A: RbAdapter> {
    item: *const A::Item,
    link: RbLink,
}

impl<A: RbAdapter> Drop for Relink<A> {
    fn drop(&mut self) {
        // SAFETY: `self.item` is owned by the tree (`with_current_mut`), no
        // longer lent out; project without forming `&A::Item` so mutable
        // provenance is preserved
        unsafe {
            rb_link::<A>(self.item).write(self.link);
            // INVARIANT: still on the tree, as before the loan
            (*A::node_ptr(self.item)).linked.store(true, Relaxed);
        }
    }
}

impl<A: RbAdapter> RbCursorMut<'_, A, Box<A::Item>> {
    /// Run `f` on the current item mutably (the tree owns it as a
    /// `Box`, so uniquely); None at the ghost. `f` keeps the item's
    /// place in the order. A bare `&mut` would let the caller overwrite
    /// the item's [`RbNode`] (`*item = other`) and corrupt the tree, so
    /// the item is lent to a closure and its node's tree state put back
    /// afterwards; a node moved out of the item keeps saying it is
    /// linked, so inserting its new owner panics.
    pub fn with_current_mut<R>(&mut self, f: impl FnOnce(&mut A::Item) -> R) -> Option<R> {
        if self.cur.is_null() {
            return None;
        }
        // SAFETY: a link of the tree (type invariant), heading its item
        let item = unsafe { rb_item::<A>(self.cur) }.cast_mut();
        // SAFETY: the tree's live link
        let link = unsafe { self.cur.read() };
        let relink = Relink::<A> { item, link };
        // SAFETY: the tree owns the item as a Box, so nothing else
        // reaches it, and the cursor borrows the tree mutably; the tree
        // reads no link while `f` runs
        let r = f(unsafe { &mut *item });
        drop(relink);
        Some(r)
    }
}

/// Non-owning intrusive red-black tree over pinned items with an O(1) cached
/// leftmost pointer (Linux `struct rb_root_cached` / `timerqueue_head`).
///
/// The caller guarantees every inserted item stays pinned and alive until
/// removed via [`RbRootCached::remove`], mirroring [`crate::util::list::List`].
pub struct RbRootCached<A: RbAdapter> {
    root: Root,
    leftmost: *mut RbLink,
    _a: PhantomData<fn() -> A>,
}

// SAFETY: the tree itself only dereferences links under `&self`/`&mut self`;
// Send/Sync follow the contained item type, matching `util::list::List`.
unsafe impl<A: RbAdapter> Send for RbRootCached<A> where A::Item: Send {}
// SAFETY: as above.
unsafe impl<A: RbAdapter> Sync for RbRootCached<A> where A::Item: Sync {}

impl<A: RbAdapter> Default for RbRootCached<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: RbAdapter> RbRootCached<A> {
    /// An empty cached red-black tree.
    pub const fn new() -> Self {
        Self {
            root: Root { node: null_mut() },
            leftmost: null_mut(),
            _a: PhantomData,
        }
    }

    /// True when the tree holds no items.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.leftmost.is_null()
    }

    /// Pointer to the minimum item in O(1), or `None` if empty.
    #[inline]
    pub fn first(&self) -> Option<*const A::Item> {
        if self.leftmost.is_null() {
            return None;
        }
        // SAFETY: `self.leftmost` is a live link in this tree.
        Some(unsafe { rb_item::<A>(self.leftmost) })
    }

    /// Insert pinned `item` ordered by `less(new, existing)` (after equal
    /// keys: FIFO). Returns `true` iff `item` became the new leftmost item.
    ///
    /// # Safety
    /// `item` is pinned, not currently linked into any tree, and remains
    /// alive at its address until removed via [`Self::remove`].
    pub unsafe fn insert_by(
        &mut self,
        item: &A::Item,
        less: impl Fn(&A::Item, &A::Item) -> bool,
    ) -> bool {
        let mut parent = null_mut();
        let mut slot: *mut *mut RbLink = &raw mut self.root.node;
        let mut is_leftmost = true;
        loop {
            // SAFETY: `slot` is the root slot or a child slot of a live link.
            let cur = unsafe { *slot };
            if cur.is_null() {
                break;
            }
            parent = cur;
            // SAFETY: `cur` is a live link of this tree.
            let existing = unsafe { &*rb_item::<A>(cur) };
            if less(item, existing) {
                // SAFETY: `cur` is a live link of this tree.
                slot = unsafe { &raw mut (*cur).left };
            } else {
                is_leftmost = false;
                // SAFETY: `cur` is a live link of this tree.
                slot = unsafe { &raw mut (*cur).right };
            }
        }
        debug_assert!(A::node(item).claim(), "rbtree: item already linked");
        // SAFETY: `item` is live and pinned (caller's contract).
        let l = unsafe { rb_link::<A>(core::ptr::from_ref(item)) };
        // SAFETY: `l` is unlinked and `slot` is an empty child/root slot.
        unsafe { rb_link_node(l, parent, slot) };
        // SAFETY: `l` was just linked into this valid tree.
        unsafe { self.root.insert_color(l) };
        if is_leftmost {
            self.leftmost = l;
        }
        is_leftmost
    }

    /// Unlink `item` from this tree in O(log N), updating the cached leftmost
    /// pointer in O(1) amortized.
    ///
    /// # Safety
    /// `item` is currently linked in this tree.
    pub unsafe fn remove(&mut self, item: &A::Item) {
        // SAFETY: `item` is live and linked in this tree (caller's contract).
        let l = unsafe { rb_link::<A>(core::ptr::from_ref(item)) };
        if self.leftmost == l {
            // SAFETY: `l` is a live link of this tree.
            self.leftmost = unsafe { rb_next(l) };
        }
        // SAFETY: `l` is a live link of this tree.
        unsafe { self.root.erase(l) };
        // SAFETY: `item` is now unlinked from this tree.
        unsafe { A::node(item).release() };
    }
}

#[cfg(test)]
mod tests;
