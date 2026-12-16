//! JBD2 3-pass crash recovery (Linux `fs/jbd2/recovery.c`):
//! `PASS_SCAN` -> `PASS_REVOKE` -> `PASS_REPLAY`.

extern crate alloc;

use alloc::collections::BTreeMap;

use hk_mod::err::{EFSCORRUPTED, ModResult};

use crate::ondisk::{
    BlockHeader, JBD2_COMMIT_BLOCK, JBD2_DESCRIPTOR_BLOCK, JBD2_MAGIC_NUMBER, JBD2_REVOKE_BLOCK,
    be32, block_tail_csum, commit_block_csum, data_block_csum, parse_descriptor_tags,
    parse_revoke_block, put_be32, tag_flags,
};
use crate::{Jbd2Journal, TxState};

/// Advance a circular journal logical block index within `[first, maxlen)`.
#[inline]
fn wrap_next(first: u32, maxlen: u32, idx: u32) -> u32 {
    let n = idx + 1;
    if n >= maxlen { first } else { n }
}

/// Compare two wrapping 32-bit journal transaction sequence numbers (`a >= b`).
#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Run full 3-pass recovery on `j` starting at `st.jsb.start` / `st.jsb.sequence`.
///
/// Replays every complete committed transaction onto `j.bdev`, skips revoked
/// blocks, flushes the device, and updates `st.jsb.start = 0` and `st.jsb.sequence`.
pub fn recover(j: &Jbd2Journal, st: &mut TxState) -> ModResult<u32> {
    if st.jsb.start == 0 {
        return Ok(0);
    }
    let bs = j.blocksize as usize;
    let first = st.jsb.first;
    let maxlen = st.jsb.maxlen;
    let start_seq = st.jsb.sequence;
    let start_blk = st.jsb.start;

    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    // ------------------------------------------------------------------------
    // Pass 1: PASS_SCAN — find highest contiguous committed transaction sequence.
    // ------------------------------------------------------------------------
    let mut cur = start_blk;
    let mut next_seq = start_seq;
    let mut last_committed: Option<u32> = None;
    let mut steps = 0u32;

    while steps < maxlen {
        j.read_journal_block(cur, &mut blk)?;
        let Some(hdr) = BlockHeader::parse(&blk) else {
            break;
        };
        if hdr.sequence != next_seq {
            break;
        }
        cur = wrap_next(first, maxlen, cur);
        steps += 1;

        match hdr.blocktype {
            JBD2_DESCRIPTOR_BLOCK => {
                if st.jsb.has_csum_v2_or_v3()
                    && be32(&blk, bs - 4) != block_tail_csum(st.jsb.csum_seed, &blk)
                {
                    break;
                }
                let Ok(tags) = parse_descriptor_tags(&st.jsb, &blk) else {
                    break;
                };
                for _ in 0..tags.len() {
                    cur = wrap_next(first, maxlen, cur);
                    steps += 1;
                    if steps > maxlen {
                        break;
                    }
                }
            }
            JBD2_REVOKE_BLOCK => {
                if st.jsb.has_csum_v2_or_v3()
                    && be32(&blk, bs - 4) != block_tail_csum(st.jsb.csum_seed, &blk)
                {
                    break;
                }
            }
            JBD2_COMMIT_BLOCK => {
                if st.jsb.has_csum_v2_or_v3()
                    && be32(&blk, 16) != commit_block_csum(st.jsb.csum_seed, &blk)
                {
                    break;
                }
                last_committed = Some(next_seq);
                next_seq = next_seq.wrapping_add(1);
            }
            _ => break,
        }
    }

    let Some(end_seq) = last_committed else {
        st.jsb.start = 0;
        j.write_journal_sb(st)?;
        return Ok(0);
    };

    // ------------------------------------------------------------------------
    // Pass 2: PASS_REVOKE — record highest revoke sequence per fs_block.
    // ------------------------------------------------------------------------
    let mut revoked: BTreeMap<u64, u32> = BTreeMap::new();
    cur = start_blk;
    next_seq = start_seq;
    while seq_ge(end_seq, next_seq) {
        j.read_journal_block(cur, &mut blk)?;
        let Some(hdr) = BlockHeader::parse(&blk) else {
            return Err(EFSCORRUPTED);
        };
        if hdr.sequence != next_seq {
            break;
        }
        cur = wrap_next(first, maxlen, cur);
        match hdr.blocktype {
            JBD2_DESCRIPTOR_BLOCK => {
                let tags = parse_descriptor_tags(&st.jsb, &blk)?;
                for _ in 0..tags.len() {
                    cur = wrap_next(first, maxlen, cur);
                }
            }
            JBD2_REVOKE_BLOCK => {
                for fs_blk in parse_revoke_block(&st.jsb, &blk)? {
                    revoked
                        .entry(fs_blk)
                        .and_modify(|s| {
                            if seq_ge(next_seq, *s) {
                                *s = next_seq;
                            }
                        })
                        .or_insert(next_seq);
                }
            }
            JBD2_COMMIT_BLOCK => {
                next_seq = next_seq.wrapping_add(1);
            }
            _ => break,
        }
    }

    // ------------------------------------------------------------------------
    // Pass 3: PASS_REPLAY — write non-revoked data blocks to filesystem bdev.
    // ------------------------------------------------------------------------
    let mut data_buf = hk_mod::try_vec(bs, 0u8)?;
    let mut replayed = 0u32;
    cur = start_blk;
    next_seq = start_seq;

    while seq_ge(end_seq, next_seq) {
        j.read_journal_block(cur, &mut blk)?;
        let Some(hdr) = BlockHeader::parse(&blk) else {
            return Err(EFSCORRUPTED);
        };
        if hdr.sequence != next_seq {
            break;
        }
        cur = wrap_next(first, maxlen, cur);
        match hdr.blocktype {
            JBD2_DESCRIPTOR_BLOCK => {
                let tags = parse_descriptor_tags(&st.jsb, &blk)?;
                for tag in tags {
                    j.read_journal_block(cur, &mut data_buf)?;
                    cur = wrap_next(first, maxlen, cur);
                    // Linux `jbd2_block_tag_csum_verify` hashes the on-journal
                    // (pre-unescape) block bytes before restoring `JBD2_MAGIC_NUMBER`.
                    if st.jsb.has_csum_v3() {
                        let calc = data_block_csum(st.jsb.csum_seed, next_seq, &data_buf);
                        if calc != tag.csum {
                            return Err(EFSCORRUPTED);
                        }
                    } else if st.jsb.has_csum_v2() {
                        let calc = data_block_csum(st.jsb.csum_seed, next_seq, &data_buf) & 0xffff;
                        if calc != (tag.csum & 0xffff) {
                            return Err(EFSCORRUPTED);
                        }
                    }
                    if tag.flags & tag_flags::ESCAPE != 0 {
                        put_be32(&mut data_buf, 0, JBD2_MAGIC_NUMBER);
                    }
                    if revoked
                        .get(&tag.fs_block)
                        .is_some_and(|&rseq| seq_ge(rseq, next_seq))
                    {
                        continue;
                    }
                    let bh = j.bdev.getblk(tag.fs_block, j.blocksize)?;
                    bh.write_data(0, &data_buf);
                    bh.set_uptodate();
                    bh.mark_dirty();
                    bh.sync_dirty()?;
                    replayed += 1;
                }
            }
            JBD2_REVOKE_BLOCK => {}
            JBD2_COMMIT_BLOCK => {
                next_seq = next_seq.wrapping_add(1);
            }
            _ => break,
        }
    }

    j.bdev.sync()?;
    let _ = j.bdev.issue_flush();
    st.jsb.start = 0;
    st.jsb.sequence = end_seq.wrapping_add(1);
    j.write_journal_sb(st)?;
    Ok(replayed)
}
