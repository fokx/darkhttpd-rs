pub mod config;
pub mod http;
pub mod sys;

use std::process::ExitCode;

use config::Config;
use http::run_event_loop;
use sys::{
    PidFile, change_root, daemonize_finish, daemonize_start, drop_privileges, init_sockin,
    print_rusage_stats, setup_signals, xclose,
};

pub fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(mut cfg) = Config::from_args(&args) else {
        return ExitCode::SUCCESS;
    };

    let sockin = init_sockin(
        cfg.bindaddr.as_deref(),
        cfg.bindport,
        cfg.inet6,
        cfg.max_connections,
        cfg.want_accf,
    );

    let lifeline = if cfg.want_daemon {
        Some(daemonize_start())
    } else {
        None
    };

    setup_signals();

    if cfg.want_chroot {
        change_root(&mut cfg.wwwroot, cfg.want_single_file);
    }

    drop_privileges(cfg.drop_gid, cfg.drop_uid);

    let _pidfile = cfg.pidfile_name.as_deref().map(PidFile::create);

    if let Some(dl) = lifeline {
        daemonize_finish(dl);
    }

    let stats = run_event_loop(sockin, &cfg);
    xclose(sockin);
    drop(_pidfile);
    print_rusage_stats(stats.num_requests, stats.total_in, stats.total_out);
    ExitCode::SUCCESS
}
