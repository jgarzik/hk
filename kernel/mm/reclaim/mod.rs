//! Memory reclaim, LRU lists, shrinkers, OOM killer, and swap

pub mod lru;
pub mod oom_kill;
pub mod shrinker;
pub mod swap;
pub mod vmscan;
