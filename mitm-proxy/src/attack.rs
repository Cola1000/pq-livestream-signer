//! E3 attack modes and the virtual playlist mapping.
//!
//! The proxy serves a "virtual" playlist to the viewer: virtual media number `v` maps to a genuine
//! (upstream) segment or to a segment inserted by the attacker. This way, attacks on the playlist (dropping,
//! inserting, swapping segments) still produce a consistent HLS playlist, and players such as
//! hls.js keep playing it. What is being evaluated is whether the chain checker notices.

/// Proxy mode. Every attack starts at a single point (`at`), except `Resign`, which applies from the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mode {
    /// Control: no attack (measures false alarms).
    None,
    /// One segment and its sidecar are dropped from the playlist.
    Drop,
    /// An inserted segment without a sidecar.
    InsertUnsigned,
    /// An inserted segment with a sidecar signed by the attacker's key.
    InsertForeign,
    /// Two consecutive segments are swapped.
    Reorder,
    /// An old segment with its genuine (valid) sidecar is inserted again.
    Replay,
    /// From the attack point on, sidecars are removed (404): the stream is served unsigned.
    StripManifest,
    /// From the attack point on, the ML-DSA-44 signature is stripped from the sidecar (only Ed25519 is left).
    Downgrade,
    /// The whole stream is re-signed with the attacker's key (caught only because the key is pinned).
    Resign,
    /// The content of one segment is replaced; the genuine sidecar is kept.
    Substitute,
    /// Not an attack: every segment or sidecar request fails with probability `p`.
    Loss,
}

impl Mode {
    pub const ALL: [Mode; 11] = [
        Mode::None,
        Mode::Drop,
        Mode::InsertUnsigned,
        Mode::InsertForeign,
        Mode::Reorder,
        Mode::Replay,
        Mode::StripManifest,
        Mode::Downgrade,
        Mode::Resign,
        Mode::Substitute,
        Mode::Loss,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Mode::None => "none",
            Mode::Drop => "drop",
            Mode::InsertUnsigned => "insert-unsigned",
            Mode::InsertForeign => "insert-foreign",
            Mode::Reorder => "reorder",
            Mode::Replay => "replay",
            Mode::StripManifest => "strip-manifest",
            Mode::Downgrade => "downgrade",
            Mode::Resign => "resign",
            Mode::Substitute => "substitute",
            Mode::Loss => "loss",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == s)
    }

    pub fn is_attack(self) -> bool {
        !matches!(self, Mode::None | Mode::Loss)
    }

    fn inserts(self) -> bool {
        matches!(
            self,
            Mode::InsertUnsigned | Mode::InsertForeign | Mode::Replay
        )
    }
}

/// Inserted and replacement segments are copies of the segment `REPLAY_BACK` positions earlier: valid,
/// playable video content, but not what should be shown at that position.
pub const REPLAY_BACK: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Upstream(u64),
    Injected { copy_of: u64 },
}

/// One attack: `at` in upstream numbers; `shift` = virtual number − upstream number before the attack
/// (non-zero if the proxy has already run another attack that shifted the numbering).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub mode: Mode,
    pub at: u64,
    pub shift: i64,
}

impl Plan {
    fn local(&self, v: u64) -> Option<u64> {
        u64::try_from(v as i64 - self.shift).ok()
    }

    fn to_virtual(self, local: u64) -> Option<u64> {
        u64::try_from(local as i64 + self.shift).ok()
    }

    /// Where virtual segment `v` comes from.
    pub fn source(&self, v: u64) -> Option<Source> {
        let (v, a) = (self.local(v)?, self.at);
        Some(match self.mode {
            Mode::Drop if v >= a => Source::Upstream(v + 1),
            m if m.inserts() && v == a => Source::Injected {
                copy_of: a.saturating_sub(REPLAY_BACK),
            },
            m if m.inserts() && v > a => Source::Upstream(v - 1),
            Mode::Reorder if v == a => Source::Upstream(a + 1),
            Mode::Reorder if v == a + 1 => Source::Upstream(a),
            _ => Source::Upstream(v),
        })
    }

    /// The last virtual number shown when the last upstream segment is number `last`.
    pub fn last_virtual(&self, last: u64) -> Option<u64> {
        let a = self.at;
        let local = match self.mode {
            Mode::Drop if last == a => a.checked_sub(1)?, // segment a is held back, and then never shown
            Mode::Drop if last > a => last - 1,
            m if m.inserts() && last >= a => last + 1, // the inserted segment appears together with segment a
            Mode::Reorder if last == a => a.checked_sub(1)?, // a is held back until a+1 exists, then the two are swapped
            _ => last,
        };
        self.to_virtual(local)
    }

    /// Whether the attack is already in effect in the playlist served when the last upstream
    /// segment is `last`.
    pub fn active(&self, last: u64) -> bool {
        match self.mode {
            Mode::None | Mode::Loss => false,
            Mode::Resign => true,
            _ => last >= self.at,
        }
    }

    /// Virtual number of the attack point.
    pub fn virtual_at(&self) -> Option<u64> {
        self.to_virtual(self.at)
    }

    /// Numbering shift after this attack, for the next attack on the same proxy.
    pub fn shift_after(&self, last: u64) -> i64 {
        if !self.active(last) {
            return self.shift;
        }
        self.shift
            + match self.mode {
                Mode::Drop => -1,
                m if m.inserts() => 1,
                _ => 0,
            }
    }

    /// Whether the sidecar of virtual segment `v` is one of those attacked (strip, downgrade).
    pub fn from_at(&self, v: u64) -> bool {
        self.local(v).is_some_and(|l| l >= self.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Source::*;

    fn plan(mode: Mode) -> Plan {
        Plan {
            mode,
            at: 10,
            shift: 0,
        }
    }

    fn window(p: &Plan, last: u64) -> Vec<Source> {
        let lv = p.last_virtual(last).unwrap();
        (lv - 3..=lv).map(|v| p.source(v).unwrap()).collect()
    }

    #[test]
    fn drop_withholds_then_skips() {
        let p = plan(Mode::Drop);
        assert_eq!(
            window(&p, 9),
            [Upstream(6), Upstream(7), Upstream(8), Upstream(9)]
        );
        assert_eq!(
            window(&p, 10),
            [Upstream(6), Upstream(7), Upstream(8), Upstream(9)],
            "10 is held back"
        );
        assert_eq!(
            window(&p, 11),
            [Upstream(7), Upstream(8), Upstream(9), Upstream(11)],
            "10 is never shown"
        );
        assert!(!p.active(9) && p.active(10));
    }

    #[test]
    fn insert_adds_one_segment() {
        let p = plan(Mode::InsertForeign);
        assert_eq!(
            window(&p, 10),
            [
                Upstream(8),
                Upstream(9),
                Injected { copy_of: 7 },
                Upstream(10)
            ]
        );
        assert_eq!(
            window(&p, 12),
            [
                Injected { copy_of: 7 },
                Upstream(10),
                Upstream(11),
                Upstream(12)
            ]
        );
    }

    #[test]
    fn reorder_swaps_two_segments() {
        let p = plan(Mode::Reorder);
        assert_eq!(
            window(&p, 10),
            [Upstream(6), Upstream(7), Upstream(8), Upstream(9)],
            "10 is held back"
        );
        assert_eq!(
            window(&p, 11),
            [Upstream(8), Upstream(9), Upstream(11), Upstream(10)]
        );
        assert_eq!(
            window(&p, 12),
            [Upstream(9), Upstream(11), Upstream(10), Upstream(12)]
        );
    }

    #[test]
    fn numbering_stays_continuous_across_attacks() {
        let first = plan(Mode::Drop);
        let shift = first.shift_after(20);
        assert_eq!(shift, -1);
        let second = Plan {
            mode: Mode::Replay,
            at: 25,
            shift,
        };
        // Upstream 20 appears as virtual 19 in both plans
        assert_eq!(first.source(19), Some(Upstream(20)));
        assert_eq!(second.source(19), Some(Upstream(20)));
        assert_eq!(second.virtual_at(), Some(24));
        assert_eq!(second.source(24), Some(Injected { copy_of: 22 }));
    }

    #[test]
    fn mode_names_round_trip() {
        for m in Mode::ALL {
            assert_eq!(Mode::parse(m.name()), Some(m));
        }
    }
}
