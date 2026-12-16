//! Peer reputation tracking and immediate anti-poisoning blacklisting.

use aegis_types::NodeId;
use dashmap::DashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const INITIAL_PEER_SCORE: i32 = 100;
pub const BAN_THRESHOLD: i32 = 0;
pub const VALID_CHUNK_REWARD: i32 = 1;
pub const POISON_SLASH_PENALTY: i32 = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoisonIncident {
    pub chunk_idx: u64,
    pub timestamp_unix: u64,
}

#[derive(Clone, Debug)]
pub struct PeerReputationEntry {
    pub score: i32,
    pub banned: bool,
    pub valid_chunks: u64,
    pub poison_incidents: Vec<PoisonIncident>,
}

impl Default for PeerReputationEntry {
    fn default() -> Self {
        Self {
            score: INITIAL_PEER_SCORE,
            banned: false,
            valid_chunks: 0,
            poison_incidents: Vec::new(),
        }
    }
}

/// Thread-safe reputation book that tracks peer reliability and immediately bans poisoning peers.
#[derive(Clone, Default)]
pub struct PeerReputationBook {
    entries: Arc<DashMap<NodeId, PeerReputationEntry>>,
}

impl PeerReputationBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn score(&self, peer: &NodeId) -> i32 {
        self.entries
            .get(peer)
            .map(|e| e.score)
            .unwrap_or(INITIAL_PEER_SCORE)
    }

    pub fn is_banned(&self, peer: &NodeId) -> bool {
        self.entries
            .get(peer)
            .map(|e| e.banned || e.score <= BAN_THRESHOLD)
            .unwrap_or(false)
    }

    /// Rewards a peer (`+1`) for delivering a Merkle-verified chunk.
    pub fn record_valid_chunk(&self, peer: &NodeId) -> i32 {
        let mut entry = self.entries.entry(*peer).or_default();
        if !entry.banned {
            entry.score = entry.score.saturating_add(VALID_CHUNK_REWARD).min(10_000);
        }
        entry.valid_chunks = entry.valid_chunks.saturating_add(1);
        entry.score
    }

    /// Slashes a peer (`-200`) and immediately blacklists it upon chunk poisoning detection.
    pub fn slash_poisoned_chunk(&self, peer: &NodeId, chunk_idx: u64) -> i32 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut entry = self.entries.entry(*peer).or_default();
        entry.score = entry.score.saturating_sub(POISON_SLASH_PENALTY).min(0);
        entry.banned = true;
        entry.poison_incidents.push(PoisonIncident {
            chunk_idx,
            timestamp_unix: now,
        });
        entry.score
    }

    pub fn get_entry(&self, peer: &NodeId) -> Option<PeerReputationEntry> {
        self.entries.get(peer).map(|e| e.clone())
    }

    pub fn banned_peers(&self) -> Vec<NodeId> {
        self.entries
            .iter()
            .filter(|e| e.banned || e.score <= BAN_THRESHOLD)
            .map(|e| *e.key())
            .collect()
    }
}
