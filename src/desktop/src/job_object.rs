//! Process-wide Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so spawned
//! OpenSSH and mstsc child processes are terminated by the OS if SSHBay exits or crashes.

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    struct JobHandle(isize);

    static JOB: OnceLock<Option<JobHandle>> = OnceLock::new();

    fn global_job() -> Option<HANDLE> {
        JOB.get_or_init(|| unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(JobHandle(job as isize))
        })
        .as_ref()
        .map(|h| h.0 as HANDLE)
    }

    pub fn assign_child_to_job(child_pid: Option<u32>) {
        let Some(pid) = child_pid else { return };
        let Some(job) = global_job() else { return };
        unsafe {
            let proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if !proc.is_null() {
                let _ = AssignProcessToJobObject(job, proc);
                CloseHandle(proc);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn assign_child_to_job(_child_pid: Option<u32>) {}
}

pub use imp::assign_child_to_job;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assign_none_pid_is_noop() {
        assign_child_to_job(None);
    }
}
