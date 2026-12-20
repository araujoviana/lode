use std::time::Duration;

use crate::error::Result;
use crate::types::{
    CatchUpResult, ChangeEvent, Checkpoint, ExtractedDocument, ParserLimits, PowerStatus,
    SkipReason, VolumeRecord,
};

/// Narrow abstraction over a volume indexer (NTFS service, folder scanner, etc.).
pub trait VolumeSource: Send {
    fn snapshot(&mut self, sink: &mut dyn FnMut(VolumeRecord) -> Result<()>)
        -> Result<Checkpoint>;
    fn changes_since(
        &mut self,
        checkpoint: &Checkpoint,
        sink: &mut dyn FnMut(ChangeEvent) -> Result<()>,
    ) -> Result<CatchUpResult>;
}

/// Narrow abstraction over a live stream of filesystem change events.
pub trait ChangeStream: Send {
    fn next_batch(&mut self, out: &mut Vec<ChangeEvent>, timeout: Duration) -> Result<()>;
}

/// Checks whether the current user is permitted to see a directory or file.
pub trait AclChecker: Send + Sync {
    fn can_list_dir(&self, dir_path: &str) -> Result<bool>;
    fn can_read_file(&self, file_path: &str) -> Result<bool>;
}

/// Default permissive checker used in portable mode and single-user tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAclChecker;

impl AclChecker for AllowAllAclChecker {
    fn can_list_dir(&self, _dir_path: &str) -> Result<bool> {
        Ok(true)
    }

    fn can_read_file(&self, _file_path: &str) -> Result<bool> {
        Ok(true)
    }
}

/// Boundary for executing untrusted document extraction (AppContainer on Windows).
pub trait ParserSandbox: Send + Sync {
    fn extract(
        &self,
        ext: &str,
        bytes: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason>;
}

/// Reports AC/battery/saver status for throttling background indexing.
pub trait PowerMonitor: Send + Sync {
    fn status(&self) -> PowerStatus;
}

/// Default monitor that reports AC power (used in tests and unsupported environments).
#[derive(Debug, Default, Clone, Copy)]
pub struct AlwaysAcPowerMonitor;

impl PowerMonitor for AlwaysAcPowerMonitor {
    fn status(&self) -> PowerStatus {
        PowerStatus::Ac
    }
}
