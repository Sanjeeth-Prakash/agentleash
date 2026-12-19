//! Windows only: ties the tool server (and everything it starts) to agentleash's lifetime.
//!
//! The child is put in a job object marked "kill on close". When agentleash exits, however it
//! exits (even if it is force-killed), Windows closes the job handle and ends the whole process
//! tree, so no `npx` or `.cmd` wrapper can leave a server running in the background.

use std::os::windows::io::RawHandle;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

/// Owns the job handle. Dropping it kills every process still in the job.
pub struct KillOnClose(HANDLE);

// SAFETY: a job handle is just a kernel object reference; it may be closed from any thread.
unsafe impl Send for KillOnClose {}

impl KillOnClose {
    /// Puts the process behind `process` into a new kill-on-close job. `None` if Windows refuses
    /// (for example the process is already in a job that forbids nesting); the proxy still works,
    /// it just cannot promise to clean up grandchildren.
    pub fn adopt(process: RawHandle) -> Option<KillOnClose> {
        // SAFETY: plain Win32 calls with valid arguments; the handle is closed on every failure path.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 || AssignProcessToJobObject(job, process as HANDLE) == 0 {
                CloseHandle(job);
                return None;
            }
            Some(KillOnClose(job))
        }
    }
}

impl Drop for KillOnClose {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
