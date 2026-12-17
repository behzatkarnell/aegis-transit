//! BitVec-backed verified chunk resume store (`<session>.resume.bin` + `<session>.enc.part`).

use aegis_types::{AegisError, AegisResult, SessionId, TransferManifest};
use bitvec::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ResumeMetadata {
    session_id: SessionId,
    file_size: u64,
    chunk_size: u32,
    total_chunks: u64,
    r_enc: [u8; 32],
    completed_bitmap: BitVec<u8, Msb0>,
}

/// Computes the expected encrypted chunk byte length for `chunk_idx` given a `TransferManifest`.
pub fn expected_chunk_len(manifest: &TransferManifest, chunk_idx: u64) -> AegisResult<usize> {
    if manifest.total_chunks == 0 || chunk_idx >= manifest.total_chunks {
        return Err(AegisError::IntegrityFailure {
            chunk_idx,
            reason: format!(
                "chunk_idx {chunk_idx} out of bounds for total_chunks={}",
                manifest.total_chunks
            ),
        });
    }
    let cs = manifest.chunk_size as u64;
    if cs == 0 {
        return Err(AegisError::IntegrityFailure {
            chunk_idx,
            reason: "manifest chunk_size cannot be 0".into(),
        });
    }
    if chunk_idx + 1 < manifest.total_chunks {
        Ok(cs as usize)
    } else {
        let prefix_bytes =
            chunk_idx
                .checked_mul(cs)
                .ok_or_else(|| AegisError::IntegrityFailure {
                    chunk_idx,
                    reason: "chunk offset overflow".into(),
                })?;
        if manifest.file_size < prefix_bytes {
            return Err(AegisError::IntegrityFailure {
                chunk_idx,
                reason: "file_size smaller than preceding chunks".into(),
            });
        }
        let rem = manifest.file_size - prefix_bytes;
        if rem > cs {
            return Err(AegisError::IntegrityFailure {
                chunk_idx,
                reason: format!("final chunk remainder {rem} exceeds chunk_size {cs}"),
            });
        }
        Ok(rem as usize)
    }
}

/// Persistent resume store that writes encrypted chunks to disk ONLY AFTER Merkle verification passes.
pub struct ChunkResumeStore {
    meta: ResumeMetadata,
    resume_path: PathBuf,
    part_path: PathBuf,
}

impl ChunkResumeStore {
    /// Opens an existing resume store or initializes a new one for `manifest` inside `staging_dir`.
    pub fn open_or_create(staging_dir: &Path, manifest: &TransferManifest) -> AegisResult<Self> {
        fs::create_dir_all(staging_dir)?;
        let session_hex = manifest.session_id.to_hex();
        let resume_path = staging_dir.join(format!("{session_hex}.resume.bin"));
        let part_path = staging_dir.join(format!("{session_hex}.enc.part"));

        let meta = if resume_path.exists() {
            let bytes = fs::read(&resume_path)?;
            let loaded: ResumeMetadata = bincode::deserialize(&bytes).map_err(|e| {
                AegisError::Serialization(format!("failed to decode resume bitmap: {e}"))
            })?;
            if loaded.session_id != manifest.session_id
                || loaded.r_enc != manifest.r_enc
                || loaded.file_size != manifest.file_size
                || loaded.chunk_size != manifest.chunk_size
                || loaded.total_chunks != manifest.total_chunks
            {
                return Err(AegisError::Network(
                    "existing resume state does not match TransferManifest".into(),
                ));
            }
            loaded
        } else {
            let total = manifest.total_chunks as usize;
            let meta = ResumeMetadata {
                session_id: manifest.session_id,
                file_size: manifest.file_size,
                chunk_size: manifest.chunk_size,
                total_chunks: manifest.total_chunks,
                r_enc: manifest.r_enc,
                completed_bitmap: bitvec![u8, Msb0; 0; total],
            };
            Self::persist_metadata(&resume_path, &meta)?;
            meta
        };

        Ok(Self {
            meta,
            resume_path,
            part_path,
        })
    }

    fn persist_metadata(resume_path: &Path, meta: &ResumeMetadata) -> AegisResult<()> {
        let encoded = bincode::serialize(meta).map_err(|e| {
            AegisError::Serialization(format!("failed to encode resume bitmap: {e}"))
        })?;
        let tmp_path = resume_path.with_extension("bin.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, resume_path)?;
        Ok(())
    }

    pub fn resume_file_path(&self) -> &Path {
        &self.resume_path
    }

    pub fn part_file_path(&self) -> &Path {
        &self.part_path
    }

    pub fn is_chunk_verified(&self, chunk_idx: u64) -> bool {
        let idx = chunk_idx as usize;
        self.meta
            .completed_bitmap
            .get(idx)
            .map(|b| *b)
            .unwrap_or(false)
    }

    /// Returns all chunk indices not yet Merkle-verified and persisted.
    pub fn missing_chunks(&self) -> Vec<u64> {
        self.meta
            .completed_bitmap
            .iter()
            .enumerate()
            .filter_map(|(i, bit)| if !*bit { Some(i as u64) } else { None })
            .collect()
    }

    /// Returns `true` when 100% of chunks have been verified and persisted.
    pub fn is_complete(&self) -> bool {
        self.meta.completed_bitmap.all()
    }

    pub fn completed_count(&self) -> u64 {
        self.meta.completed_bitmap.count_ones() as u64
    }

    /// Persists a Merkle-verified encrypted chunk at its exact offset in `<session>.enc.part`
    /// and updates `<session>.resume.bin`. MUST ONLY be called after Merkle verification passes.
    pub fn record_verified_chunk(&mut self, chunk_idx: u64, ciphertext: &[u8]) -> AegisResult<()> {
        if chunk_idx >= self.meta.total_chunks {
            return Err(AegisError::IntegrityFailure {
                chunk_idx,
                reason: "chunk index out of range".into(),
            });
        }
        let offset = chunk_idx
            .checked_mul(self.meta.chunk_size as u64)
            .ok_or_else(|| AegisError::Io("chunk file offset overflow".into()))?;

        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&self.part_path)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(ciphertext)?;
            file.sync_data()?;
        }

        self.meta.completed_bitmap.set(chunk_idx as usize, true);
        Self::persist_metadata(&self.resume_path, &self.meta)
    }

    /// Reads and returns all verified encrypted chunks in order (`0..total_chunks`).
    pub fn assemble_encrypted_chunks(&self) -> AegisResult<Vec<Vec<u8>>> {
        if !self.is_complete() {
            return Err(AegisError::Network(format!(
                "cannot assemble incomplete transfer ({} chunks remaining)",
                self.missing_chunks().len()
            )));
        }
        if self.meta.total_chunks == 0 {
            return Ok(Vec::new());
        }

        let mut file = OpenOptions::new().read(true).open(&self.part_path)?;
        let mut chunks = Vec::with_capacity(self.meta.total_chunks as usize);
        let cs = self.meta.chunk_size as u64;

        for idx in 0..self.meta.total_chunks {
            let chunk_len = if idx + 1 < self.meta.total_chunks {
                cs as usize
            } else {
                (self.meta.file_size - idx * cs) as usize
            };
            let mut buf = vec![0u8; chunk_len];
            file.seek(SeekFrom::Start(idx * cs))?;
            file.read_exact(&mut buf)?;
            chunks.push(buf);
        }
        Ok(chunks)
    }
}
