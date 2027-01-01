use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
use std::collections::BTreeMap;

pub fn lock() -> Result<(), ()> {
    // The CLI is single-threaded. Set these before reading untrusted bytes.
    let zero = libc::rlimit {rlim_cur: 0, rlim_max: 0};
    // SAFETY: the rlimit pointer is live, and prctl takes only integer arguments here.
    unsafe {
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
            || libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(());
        }
    }
    let allowed = [
        libc::SYS_read, libc::SYS_write, libc::SYS_writev, libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_brk, libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mremap,
        libc::SYS_mprotect, libc::SYS_madvise, libc::SYS_futex,
        libc::SYS_clock_gettime, libc::SYS_getrandom, libc::SYS_getpid,
        libc::SYS_gettid, libc::SYS_rt_sigreturn, libc::SYS_rt_sigprocmask,
        libc::SYS_exit, libc::SYS_exit_group,
    ];
    let rules: BTreeMap<_,_> = allowed.into_iter().map(|call| (call, vec![])).collect();
    let filter = SeccompFilter::new(
        rules, SeccompAction::Errno(libc::EPERM as u32), SeccompAction::Allow,
        TargetArch::try_from(std::env::consts::ARCH).map_err(|_| ())?,
    ).map_err(|_| ())?;
    let program: BpfProgram = filter.try_into().map_err(|_| ())?;
    seccompiler::apply_filter(&program).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    #[test]
    fn restrictions() {
        super::lock().unwrap();
        // SAFETY: null pointers are used only to check denial of these syscalls.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE,0,0,0,0),-1);
            assert_eq!(libc::syscall(libc::SYS_openat, -1, std::ptr::null::<u8>(),0,0),-1);
            assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EPERM));
            assert_eq!(libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM,0),-1);
            assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EPERM));
            assert_eq!(libc::syscall(libc::SYS_execve, std::ptr::null::<u8>(),0,0),-1);
            assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EPERM));
            assert_eq!(libc::syscall(libc::SYS_execveat, -1, std::ptr::null::<u8>(),0,0,0),-1);
            assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EPERM));
        }
    }
}
