use std::ffi::{CStr, CString};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

static RUNNING: AtomicBool = AtomicBool::new(true);

pub fn is_running() -> bool {
    RUNNING.load(Ordering::Relaxed)
}

pub fn stop_running() {
    RUNNING.store(false, Ordering::Relaxed);
}

pub fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

pub fn die_errno(msg: &str) -> ! {
    let err = io::Error::last_os_error();
    eprintln!("error: {msg}: {err}");
    std::process::exit(1);
}

pub fn warn_errno(msg: &str) {
    let err = io::Error::last_os_error();
    eprintln!("warning: {msg}: {err}");
}

pub fn xclose(fd: RawFd) {
    if unsafe { libc::close(fd) } == -1 {
        die_errno("close()");
    }
}

pub fn set_nonblock(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags == -1 {
            die_errno("fcntl(F_GETFL)");
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == -1 {
            die_errno("fcntl() to set O_NONBLOCK");
        }
    }
}

pub fn get_uid() -> libc::uid_t {
    unsafe { libc::getuid() }
}

pub fn now_secs() -> i64 {
    unsafe { libc::time(std::ptr::null_mut()) as i64 }
}

extern "C" fn handle_sig(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::Relaxed);
}

pub fn setup_signals() {
    unsafe {
        if libc::signal(libc::SIGPIPE, libc::SIG_IGN) == libc::SIG_ERR {
            die_errno("signal(ignore SIGPIPE)");
        }
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sig as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // No SA_RESTART so poll() returns EINTR
        if libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) == -1 {
            die_errno("sigaction(SIGINT)");
        }
        if libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) == -1 {
            die_errno("sigaction(SIGTERM)");
        }
    }
}

fn format_ipv6(addr: &Ipv6Addr) -> String {
    if let Some(v4) = addr.to_ipv4_mapped() {
        v4.to_string()
    } else {
        addr.to_string()
    }
}

pub fn init_sockin(
    bindaddr: Option<&str>,
    bindport: u16,
    inet6: bool,
    max_connections: i32,
    want_accf: bool,
) -> RawFd {
    let sockin: RawFd;
    unsafe {
        if inet6 {
            let addr_str = bindaddr.unwrap_or("::");
            let addr: Ipv6Addr = addr_str
                .parse()
                .unwrap_or_else(|_| die("malformed --addr argument"));
            sockin = libc::socket(libc::PF_INET6, libc::SOCK_STREAM, 0);
            if sockin == -1 {
                die_errno("socket()");
            }
            set_common_sockopts(sockin);
            let sockopt: libc::c_int = 0;
            if libc::setsockopt(
                sockin,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &sockopt as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) < 0
            {
                die_errno("setsockopt (IPV6_V6ONLY)");
            }

            let mut sa6: libc::sockaddr_in6 = std::mem::zeroed();
            sa6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa6.sin6_port = bindport.to_be();
            sa6.sin6_addr = libc::in6_addr {
                s6_addr: addr.octets(),
            };
            if libc::bind(
                sockin,
                &sa6 as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ) == -1
            {
                die_errno(&format!("bind(port {bindport})"));
            }
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            if libc::getsockname(sockin, &mut sa6 as *mut _ as *mut libc::sockaddr, &mut len) == -1
            {
                die_errno("getsockname()");
            }
            let bound_ip = Ipv6Addr::from(sa6.sin6_addr.s6_addr);
            let bound_port = u16::from_be(sa6.sin6_port);
            println!(
                "listening on: http://[{}]:{}/",
                format_ipv6(&bound_ip),
                bound_port
            );
        } else {
            let addr_str = bindaddr.unwrap_or("0.0.0.0");
            let addr: Ipv4Addr = addr_str
                .parse()
                .unwrap_or_else(|_| die("malformed --addr argument"));
            sockin = libc::socket(libc::PF_INET, libc::SOCK_STREAM, 0);
            if sockin == -1 {
                die_errno("socket()");
            }
            set_common_sockopts(sockin);

            let mut sa4: libc::sockaddr_in = std::mem::zeroed();
            sa4.sin_family = libc::AF_INET as libc::sa_family_t;
            sa4.sin_port = bindport.to_be();
            sa4.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(addr.octets()),
            };
            if libc::bind(
                sockin,
                &sa4 as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) == -1
            {
                die_errno(&format!("bind(port {bindport})"));
            }
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockname(sockin, &mut sa4 as *mut _ as *mut libc::sockaddr, &mut len) == -1
            {
                die_errno("getsockname()");
            }
            let bound_ip = Ipv4Addr::from(sa4.sin_addr.s_addr.to_ne_bytes());
            let bound_port = u16::from_be(sa4.sin_port);
            println!("listening on: http://{bound_ip}:{bound_port}/");
        }

        if libc::listen(sockin, max_connections) == -1 {
            die_errno("listen()");
        }
        set_nonblock(sockin);
    }

    if want_accf {
        #[cfg(target_os = "freebsd")]
        unsafe {
            #[repr(C)]
            struct AcceptFilterArg {
                af_name: [libc::c_char; 16],
                af_arg: [libc::c_char; 240],
            }
            let mut filt: AcceptFilterArg = std::mem::zeroed();
            let name = b"httpready\0";
            for (i, &b) in name.iter().enumerate() {
                filt.af_name[i] = b as libc::c_char;
            }
            const SO_ACCEPTFILTER: libc::c_int = 0x1000;
            if libc::setsockopt(
                sockin,
                libc::SOL_SOCKET,
                SO_ACCEPTFILTER,
                &filt as *const _ as *const libc::c_void,
                std::mem::size_of::<AcceptFilterArg>() as libc::socklen_t,
            ) == -1
            {
                let err = io::Error::last_os_error();
                eprintln!("cannot enable acceptfilter: {err}");
            } else {
                println!("enabled acceptfilter");
            }
        }
        #[cfg(not(target_os = "freebsd"))]
        println!("this platform doesn't support acceptfilter");
    }

    sockin
}

unsafe fn set_common_sockopts(sock: RawFd) {
    unsafe {
        let sockopt: libc::c_int = 1;
        if libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &sockopt as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == -1
        {
            die_errno("setsockopt(SO_REUSEADDR)");
        }
        if libc::setsockopt(
            sock,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &sockopt as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == -1
        {
            die_errno("setsockopt(TCP_NODELAY)");
        }
    }
}

pub enum AcceptResult {
    Accepted { fd: RawFd, client_ip: String },
    WouldBlock,
    TooManyFiles,
    OtherError,
}

pub fn accept_client(sockin: RawFd, inet6: bool) -> AcceptResult {
    unsafe {
        if inet6 {
            let mut sa6: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let fd = libc::accept(sockin, &mut sa6 as *mut _ as *mut libc::sockaddr, &mut len);
            if fd == -1 {
                return classify_accept_err();
            }
            set_nonblock(fd);
            let ip = Ipv6Addr::from(sa6.sin6_addr.s6_addr);
            AcceptResult::Accepted {
                fd,
                client_ip: format_ipv6(&ip),
            }
        } else {
            let mut sa4: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let fd = libc::accept(sockin, &mut sa4 as *mut _ as *mut libc::sockaddr, &mut len);
            if fd == -1 {
                return classify_accept_err();
            }
            set_nonblock(fd);
            let ip = Ipv4Addr::from(sa4.sin_addr.s_addr.to_ne_bytes());
            AcceptResult::Accepted {
                fd,
                client_ip: ip.to_string(),
            }
        }
    }
}

fn classify_accept_err() -> AcceptResult {
    let err = io::Error::last_os_error();
    let code = err.raw_os_error().unwrap_or(0);
    if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
        return AcceptResult::WouldBlock;
    }
    eprintln!("warning: accept(): {err}");
    if code == libc::EMFILE || code == libc::ENFILE {
        AcceptResult::TooManyFiles
    } else {
        AcceptResult::OtherError
    }
}

pub enum IoResult {
    Ok(usize),
    WouldBlock,
    ClosedOrError,
}

pub fn recv_bytes(sock: RawFd, buf: &mut [u8]) -> IoResult {
    let n = unsafe { libc::recv(sock, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n > 0 {
        IoResult::Ok(n as usize)
    } else if n == 0 {
        IoResult::ClosedOrError
    } else {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
            IoResult::WouldBlock
        } else {
            IoResult::ClosedOrError
        }
    }
}

pub fn send_bytes(sock: RawFd, buf: &[u8]) -> IoResult {
    let n = unsafe { libc::send(sock, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
    if n > 0 {
        IoResult::Ok(n as usize)
    } else if n == 0 {
        IoResult::ClosedOrError
    } else {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
            IoResult::WouldBlock
        } else {
            IoResult::ClosedOrError
        }
    }
}

pub fn open_readonly_nonblock(path: &str) -> Result<RawFd, io::Error> {
    let c_path = CString::new(path).map_err(|_| io::Error::from_raw_os_error(libc::ENOENT))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
    if fd == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn send_from_file(sock: RawFd, file_fd: RawFd, offset: i64, size: usize) -> IoResult {
    #[cfg(target_os = "linux")]
    {
        let chunk = size.min(1 << 20);
        let mut ofs = offset as libc::off_t;
        let n = unsafe { libc::sendfile(sock, file_fd, &mut ofs, chunk) };
        if n > 0 {
            return IoResult::Ok(n as usize);
        } else if n == 0 {
            return IoResult::ClosedOrError;
        } else {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                return IoResult::WouldBlock;
            }
            if code != libc::EINVAL && code != libc::ENOSYS {
                return IoResult::ClosedOrError;
            }
            // Fall through to pread + send if sendfile isn't supported for this fd.
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        let mut sbytes: libc::off_t = 0;
        let ret = unsafe {
            libc::sendfile(
                file_fd,
                sock,
                offset as libc::off_t,
                size,
                std::ptr::null_mut(),
                &mut sbytes,
                0,
            )
        };
        if ret == -1 {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                if sbytes == 0 {
                    return IoResult::WouldBlock;
                } else {
                    return IoResult::Ok(sbytes as usize);
                }
            }
            return IoResult::ClosedOrError;
        } else {
            return IoResult::Ok(if sbytes > 0 { sbytes as usize } else { size });
        }
    }

    let mut buf = [0u8; 1 << 15];
    let amount = buf.len().min(size);
    let nread = unsafe {
        libc::pread(
            file_fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            amount,
            offset as libc::off_t,
        )
    };
    if nread <= 0 {
        return IoResult::ClosedOrError;
    }
    send_bytes(sock, &buf[..nread as usize])
}

fn format_time(when: i64, fmt: &CStr, utc: bool) -> String {
    unsafe {
        let t = when as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        let res = if utc {
            libc::gmtime_r(&t, &mut tm)
        } else {
            libc::localtime_r(&t, &mut tm)
        };
        if res.is_null() {
            return String::new();
        }
        let mut buf = [0u8; 64];
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr(),
            &tm,
        );
        if n == 0 {
            return String::new();
        }
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

pub fn rfc1123_date(when: i64) -> String {
    format_time(when, c"%a, %d %b %Y %H:%M:%S GMT", true)
}

pub fn clf_date(when: i64) -> String {
    format_time(when, c"[%d/%b/%Y:%H:%M:%S %z]", false)
}

pub fn dir_mtime_str(when: i64) -> String {
    format_time(when, c"%Y-%m-%d %H:%M", false)
}

pub fn syslog_info(line: &str) {
    if let Ok(c_line) = CString::new(line) {
        unsafe {
            libc::syslog(libc::LOG_INFO, c"%s".as_ptr(), c_line.as_ptr());
        }
    }
}

pub fn resolve_uid(s: &str) -> libc::uid_t {
    if let Ok(c_s) = CString::new(s) {
        unsafe {
            let pw = libc::getpwnam(c_s.as_ptr());
            if !pw.is_null() {
                return (*pw).pw_uid;
            }
            if let Ok(uid) = s.parse::<u32>() {
                let pw = libc::getpwuid(uid as libc::uid_t);
                if !pw.is_null() {
                    return (*pw).pw_uid;
                }
            }
        }
    }
    die(&format!("no such uid: `{s}'"));
}

pub fn resolve_gid(s: &str) -> libc::gid_t {
    if let Ok(c_s) = CString::new(s) {
        unsafe {
            let gr = libc::getgrnam(c_s.as_ptr());
            if !gr.is_null() {
                return (*gr).gr_gid;
            }
            if let Ok(gid) = s.parse::<u32>() {
                let gr = libc::getgrgid(gid as libc::gid_t);
                if !gr.is_null() {
                    return (*gr).gr_gid;
                }
            }
        }
    }
    die(&format!("no such gid: `{s}'"));
}

pub fn drop_privileges(gid: Option<libc::gid_t>, uid: Option<libc::uid_t>) {
    unsafe {
        if let Some(g) = gid {
            let list = [g];
            if libc::setgroups(1, list.as_ptr()) == -1 {
                die_errno(&format!("setgroups([{g}])"));
            }
            if libc::setgid(g) == -1 {
                die_errno(&format!("setgid({g})"));
            }
            println!("set gid to {g}");
        }
        if let Some(u) = uid {
            if libc::setuid(u) == -1 {
                die_errno(&format!("setuid({u})"));
            }
            println!("set uid to {u}");
        }
    }
}

pub fn change_root(wwwroot: &mut String, single_file: bool) {
    unsafe {
        #[cfg(target_os = "freebsd")]
        {
            // Support unprivileged chroot on FreeBSD 14+ when enabled.
            const PROC_NO_NEW_PRIVS_CTL: libc::c_int = 11;
            const PROC_NO_NEW_PRIVS_ENABLE: libc::c_int = 1;
            let mut arg = PROC_NO_NEW_PRIVS_ENABLE;
            let _ = libc::procctl(
                libc::P_PID,
                libc::getpid(),
                PROC_NO_NEW_PRIVS_CTL,
                &mut arg as *mut _ as *mut libc::c_void,
            );
        }

        unsafe extern "C" {
            fn tzset();
        }
        tzset();

        if single_file {
            let chroot_dir = if let Some(slash) = wwwroot.rfind('/') {
                let dir = if slash == 0 {
                    "/".to_string()
                } else {
                    wwwroot[..=slash].to_string()
                };
                *wwwroot = wwwroot[slash..].to_string();
                let c_dir = CString::new(dir.as_str()).unwrap_or_else(|_| die("invalid wwwroot"));
                if libc::chdir(c_dir.as_ptr()) == -1 {
                    die_errno(&format!("chdir({dir})"));
                }
                dir
            } else {
                ".".to_string()
            };
            let c_dir = CString::new(chroot_dir.as_str()).unwrap_or_else(|_| die("invalid path"));
            if libc::chroot(c_dir.as_ptr()) == -1 {
                die_errno(&format!("chroot(\"{chroot_dir}\")"));
            }
            println!("chrooted to \"{chroot_dir}\"");
        } else {
            let c_root = CString::new(wwwroot.as_str()).unwrap_or_else(|_| die("invalid wwwroot"));
            if libc::chdir(c_root.as_ptr()) == -1 {
                die_errno(&format!("chdir(\"{wwwroot}\")"));
            }
            if libc::chroot(c".".as_ptr()) == -1 {
                die_errno("chroot(\".\")");
            }
            println!("chrooted to \"{wwwroot}\"");
            wwwroot.clear();
        }
    }
}

pub struct DaemonLifeline {
    lifeline: [RawFd; 2],
    fd_null: RawFd,
}

pub fn daemonize_start() -> DaemonLifeline {
    unsafe {
        let mut lifeline = [-1; 2];
        if libc::pipe(lifeline.as_mut_ptr()) == -1 {
            die_errno("pipe(lifeline)");
        }
        let fd_null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR, 0);
        if fd_null == -1 {
            die_errno("open(/dev/null)");
        }
        let f = libc::fork();
        if f == -1 {
            die_errno("fork");
        } else if f != 0 {
            if libc::close(lifeline[1]) == -1 {
                warn_errno("close lifeline in parent");
            }
            let mut tmp = [0u8; 1];
            if libc::read(lifeline[0], tmp.as_mut_ptr() as *mut libc::c_void, 1) == -1 {
                warn_errno("read lifeline in parent");
            }
            let mut status: libc::c_int = 0;
            let w = libc::waitpid(f, &mut status, libc::WNOHANG);
            if w == -1 {
                die_errno("waitpid");
            } else if w == 0 {
                std::process::exit(0);
            } else {
                let code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    1
                };
                std::process::exit(code);
            }
        }
        DaemonLifeline { lifeline, fd_null }
    }
}

pub fn daemonize_finish(dl: DaemonLifeline) {
    unsafe {
        if libc::setsid() == -1 {
            die_errno("setsid");
        }
        if libc::close(dl.lifeline[0]) == -1 {
            warn_errno("close read end of lifeline in child");
        }
        if libc::close(dl.lifeline[1]) == -1 {
            warn_errno("couldn't cut the lifeline");
        }
        if libc::dup2(dl.fd_null, libc::STDIN_FILENO) == -1 {
            warn_errno("dup2(stdin)");
        }
        if libc::dup2(dl.fd_null, libc::STDOUT_FILENO) == -1 {
            warn_errno("dup2(stdout)");
        }
        if libc::dup2(dl.fd_null, libc::STDERR_FILENO) == -1 {
            warn_errno("dup2(stderr)");
        }
        if dl.fd_null > 2 {
            libc::close(dl.fd_null);
        }
    }
}

pub struct PidFile {
    path: String,
    fd: RawFd,
}

impl PidFile {
    pub fn create(path: &str) -> Self {
        let c_path = CString::new(path).unwrap_or_else(|_| die("invalid pidfile path"));
        unsafe {
            let fd = libc::open(
                c_path.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC | libc::O_NONBLOCK,
                0o600,
            );
            if fd == -1 {
                let err = io::Error::last_os_error();
                let code = err.raw_os_error().unwrap_or(0);
                if code == libc::EWOULDBLOCK || code == libc::EEXIST {
                    let existing = Self::read_pid(&c_path);
                    die(&format!("daemon already running with PID {existing}"));
                } else {
                    die_errno(&format!("can't create pidfile {path}"));
                }
            }

            if libc::ftruncate(fd, 0) == -1 {
                let err = io::Error::last_os_error();
                let _ = libc::unlink(c_path.as_ptr());
                xclose(fd);
                eprintln!("error: ftruncate() failed: {err}");
                std::process::exit(1);
            }

            let pidstr = format!("{}", libc::getpid());
            let written = libc::pwrite(
                fd,
                pidstr.as_ptr() as *const libc::c_void,
                pidstr.len(),
                0,
            );
            if written != pidstr.len() as isize {
                let err = io::Error::last_os_error();
                let _ = libc::unlink(c_path.as_ptr());
                xclose(fd);
                eprintln!("error: pwrite() failed: {err}");
                std::process::exit(1);
            }

            PidFile {
                path: path.to_string(),
                fd,
            }
        }
    }

    fn read_pid(c_path: &CStr) -> i32 {
        unsafe {
            let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
            if fd == -1 {
                die_errno("open pidfile");
            }
            let mut buf = [0u8; 32];
            let n = libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len() - 1);
            if n == -1 {
                die_errno("read from pidfile failed");
            }
            xclose(fd);
            let s = std::str::from_utf8(&buf[..n as usize]).unwrap_or("").trim();
            s.parse::<i32>()
                .unwrap_or_else(|_| die(&format!("invalid pidfile contents: \"{s}\"")))
        }
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if let Ok(c_path) = CString::new(self.path.as_str()) {
            unsafe {
                let _ = libc::unlink(c_path.as_ptr());
            }
        }
        if self.fd != -1 {
            unsafe {
                let _ = libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

pub fn print_rusage_stats(num_requests: u64, total_in: u64, total_out: u64) {
    unsafe {
        let mut r: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut r);
        println!(
            "CPU time used: {}.{:02} user, {}.{:02} system",
            r.ru_utime.tv_sec,
            r.ru_utime.tv_usec / 10000,
            r.ru_stime.tv_sec,
            r.ru_stime.tv_usec / 10000,
        );
        println!("Requests: {num_requests}");
        println!("Bytes: {total_in} in, {total_out} out");
    }
}
