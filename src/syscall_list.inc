/*
 * Single source of truth for mediated syscalls.
 *
 * ABW_SYSCALL(nr, name, action, path_arg, dirfd_arg, path_flags,
 *            path2_arg, dirfd2_arg, path2_flags, post)
 *
 * Grouped by purpose. Adding a syscall here is enough to both generate the
 * seccomp filter and enable dispatch; there is no second list to keep in sync.
 * Entries are guarded so the same table builds on x86_64 and aarch64.
 */

/* --- open / create -------------------------------------------------- */
#ifdef SYS_open
ABW_SYSCALL(SYS_open, "open", ABW_ACT_OPEN, 0, ABW_DIRFD_CWD,
            ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_OFLAGS, 1), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_openat
ABW_SYSCALL(SYS_openat, "openat", ABW_ACT_OPEN, 1, 0,
            ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_OFLAGS, 2), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_openat2
ABW_SYSCALL(SYS_openat2, "openat2", ABW_ACT_OPENAT2, 1, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_creat
ABW_SYSCALL(SYS_creat, "creat", ABW_ACT_PATH, 0, ABW_DIRFD_CWD,
            ABW_PF_FOLLOW | ABW_PF_MISSING_OK | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif

/* --- metadata reads ------------------------------------------------- */
#ifdef SYS_stat
ABW_SYSCALL(SYS_stat, "stat", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_lstat
ABW_SYSCALL(SYS_lstat, "lstat", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_newfstatat
ABW_SYSCALL(SYS_newfstatat, "newfstatat", ABW_ACT_PATH, 1, 0,
            ABW_PF_EMPTY_PATH | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 3), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_statx
ABW_SYSCALL(SYS_statx, "statx", ABW_ACT_PATH, 1, 0,
            ABW_PF_EMPTY_PATH | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 2), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_statfs
ABW_SYSCALL(SYS_statfs, "statfs", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_access
ABW_SYSCALL(SYS_access, "access", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_faccessat
ABW_SYSCALL(SYS_faccessat, "faccessat", ABW_ACT_PATH, 1, 0, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_faccessat2
ABW_SYSCALL(SYS_faccessat2, "faccessat2", ABW_ACT_PATH, 1, 0,
            ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 3), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_readlink
ABW_SYSCALL(SYS_readlink, "readlink", ABW_ACT_READLINK, 0, ABW_DIRFD_CWD, 0, 0, 0, 0, ABW_POST_READLINK)
#endif
#ifdef SYS_readlinkat
ABW_SYSCALL(SYS_readlinkat, "readlinkat", ABW_ACT_READLINK, 1, 0, 0, 0, 0, 0, ABW_POST_READLINK)
#endif

/* --- xattr ---------------------------------------------------------- */
#ifdef SYS_getxattr
ABW_SYSCALL(SYS_getxattr, "getxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_lgetxattr
ABW_SYSCALL(SYS_lgetxattr, "lgetxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_listxattr
ABW_SYSCALL(SYS_listxattr, "listxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_llistxattr
ABW_SYSCALL(SYS_llistxattr, "llistxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_setxattr
ABW_SYSCALL(SYS_setxattr, "setxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_lsetxattr
ABW_SYSCALL(SYS_lsetxattr, "lsetxattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_removexattr
ABW_SYSCALL(SYS_removexattr, "removexattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_lremovexattr
ABW_SYSCALL(SYS_lremovexattr, "lremovexattr", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fsetxattr
ABW_SYSCALL(SYS_fsetxattr, "fsetxattr", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fremovexattr
ABW_SYSCALL(SYS_fremovexattr, "fremovexattr", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif

/* --- watch / handle ------------------------------------------------- */
#ifdef SYS_inotify_add_watch
ABW_SYSCALL(SYS_inotify_add_watch, "inotify_add_watch", ABW_ACT_PATH, 1, ABW_DIRFD_CWD,
            ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_INMASK, 2), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_name_to_handle_at
ABW_SYSCALL(SYS_name_to_handle_at, "name_to_handle_at", ABW_ACT_PATH, 1, 0,
            ABW_PF_EMPTY_PATH | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_LINKFLAGS, 4),
            0, 0, 0, ABW_POST_NONE)
#endif

/* --- process / exec ------------------------------------------------- */
#ifdef SYS_clone
ABW_SYSCALL(SYS_clone, "clone", ABW_ACT_CLONE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_clone3
ABW_SYSCALL(SYS_clone3, "clone3", ABW_ACT_CLONE3, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_execve
ABW_SYSCALL(SYS_execve, "execve", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_execveat
ABW_SYSCALL(SYS_execveat, "execveat", ABW_ACT_PATH, 1, 0,
            ABW_PF_EMPTY_PATH | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 4), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_chdir
ABW_SYSCALL(SYS_chdir, "chdir", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchdir
ABW_SYSCALL(SYS_fchdir, "fchdir", ABW_ACT_FD_CHECK, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_getcwd
ABW_SYSCALL(SYS_getcwd, "getcwd", ABW_ACT_GETCWD, 0, 0, 0, 0, 0, 0, ABW_POST_GETCWD)
#endif

/* --- namespace / mount escape surface ------------------------------- */
#ifdef SYS_chroot
ABW_SYSCALL(SYS_chroot, "chroot", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mount
ABW_SYSCALL(SYS_mount, "mount", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_umount2
ABW_SYSCALL(SYS_umount2, "umount2", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_pivot_root
ABW_SYSCALL(SYS_pivot_root, "pivot_root", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_open_by_handle_at
ABW_SYSCALL(SYS_open_by_handle_at, "open_by_handle_at", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_io_uring_setup
ABW_SYSCALL(SYS_io_uring_setup, "io_uring_setup", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fsopen
ABW_SYSCALL(SYS_fsopen, "fsopen", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fspick
ABW_SYSCALL(SYS_fspick, "fspick", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_open_tree
ABW_SYSCALL(SYS_open_tree, "open_tree", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_move_mount
ABW_SYSCALL(SYS_move_mount, "move_mount", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mount_setattr
ABW_SYSCALL(SYS_mount_setattr, "mount_setattr", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fsconfig
ABW_SYSCALL(SYS_fsconfig, "fsconfig", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fsmount
ABW_SYSCALL(SYS_fsmount, "fsmount", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_statmount
ABW_SYSCALL(SYS_statmount, "statmount", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_listmount
ABW_SYSCALL(SYS_listmount, "listmount", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_pidfd_getfd
ABW_SYSCALL(SYS_pidfd_getfd, "pidfd_getfd", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_setns
ABW_SYSCALL(SYS_setns, "setns", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_unshare
ABW_SYSCALL(SYS_unshare, "unshare", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_ptrace
ABW_SYSCALL(SYS_ptrace, "ptrace", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_process_vm_readv
ABW_SYSCALL(SYS_process_vm_readv, "process_vm_readv", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_process_vm_writev
ABW_SYSCALL(SYS_process_vm_writev, "process_vm_writev", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fanotify_init
ABW_SYSCALL(SYS_fanotify_init, "fanotify_init", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fanotify_mark
ABW_SYSCALL(SYS_fanotify_mark, "fanotify_mark", ABW_ACT_DENY, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif

/* --- directory / entry mutation ------------------------------------- */
#ifdef SYS_unlink
ABW_SYSCALL(SYS_unlink, "unlink", ABW_ACT_PATH, 0, ABW_DIRFD_CWD,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_unlinkat
ABW_SYSCALL(SYS_unlinkat, "unlinkat", ABW_ACT_PATH, 1, 0,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_rmdir
ABW_SYSCALL(SYS_rmdir, "rmdir", ABW_ACT_PATH, 0, ABW_DIRFD_CWD,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mkdir
ABW_SYSCALL(SYS_mkdir, "mkdir", ABW_ACT_PATH, 0, ABW_DIRFD_CWD,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mkdirat
ABW_SYSCALL(SYS_mkdirat, "mkdirat", ABW_ACT_PATH, 1, 0,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mknod
ABW_SYSCALL(SYS_mknod, "mknod", ABW_ACT_PATH, 0, ABW_DIRFD_CWD,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_mknodat
ABW_SYSCALL(SYS_mknodat, "mknodat", ABW_ACT_PATH, 1, 0,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_rename
ABW_SYSCALL(SYS_rename, "rename", ABW_ACT_PATH2, 0, ABW_DIRFD_CWD,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT,
            1, ABW_DIRFD_CWD, ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, ABW_POST_NONE)
#endif
#ifdef SYS_renameat
ABW_SYSCALL(SYS_renameat, "renameat", ABW_ACT_PATH2, 1, 0,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT,
            3, 2, ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, ABW_POST_NONE)
#endif
#ifdef SYS_renameat2
ABW_SYSCALL(SYS_renameat2, "renameat2", ABW_ACT_PATH2, 1, 0,
            ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT,
            3, 2, ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, ABW_POST_NONE)
#endif
#ifdef SYS_link
ABW_SYSCALL(SYS_link, "link", ABW_ACT_PATH2, 0, ABW_DIRFD_CWD, ABW_PF_WRITE,
            1, ABW_DIRFD_CWD, ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, ABW_POST_NONE)
#endif
#ifdef SYS_linkat
ABW_SYSCALL(SYS_linkat, "linkat", ABW_ACT_PATH2, 1, 0,
            ABW_PF_WRITE | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_LINKFLAGS, 4),
            3, 2, ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, ABW_POST_NONE)
#endif
#ifdef SYS_symlink
ABW_SYSCALL(SYS_symlink, "symlink", ABW_ACT_PATH, 1, ABW_DIRFD_CWD,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_symlinkat
ABW_SYSCALL(SYS_symlinkat, "symlinkat", ABW_ACT_PATH, 2, 1,
            ABW_PF_MISSING_OK | ABW_PF_WRITE | ABW_PF_PROTECT_MOUNTPOINT, 0, 0, 0, ABW_POST_NONE)
#endif

/* --- in-place mutation ---------------------------------------------- */
#ifdef SYS_truncate
ABW_SYSCALL(SYS_truncate, "truncate", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_chmod
ABW_SYSCALL(SYS_chmod, "chmod", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchmodat
ABW_SYSCALL(SYS_fchmodat, "fchmodat", ABW_ACT_PATH, 1, 0, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchmodat2
ABW_SYSCALL(SYS_fchmodat2, "fchmodat2", ABW_ACT_PATH, 1, 0,
            ABW_PF_WRITE | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 3), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_chown
ABW_SYSCALL(SYS_chown, "chown", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_lchown
ABW_SYSCALL(SYS_lchown, "lchown", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchownat
ABW_SYSCALL(SYS_fchownat, "fchownat", ABW_ACT_PATH, 1, 0,
            ABW_PF_WRITE | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 4), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_utime
ABW_SYSCALL(SYS_utime, "utime", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_utimes
ABW_SYSCALL(SYS_utimes, "utimes", ABW_ACT_PATH, 0, ABW_DIRFD_CWD, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_futimesat
ABW_SYSCALL(SYS_futimesat, "futimesat", ABW_ACT_PATH, 1, 0, ABW_PF_FOLLOW | ABW_PF_WRITE, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_utimensat
ABW_SYSCALL(SYS_utimensat, "utimensat", ABW_ACT_UTIMENSAT, 1, 0,
            ABW_PF_WRITE | ABW_PF_FLAGS_ARG(ABW_PF_FOLLOW_FROM_AFLAGS, 3), 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_ftruncate
ABW_SYSCALL(SYS_ftruncate, "ftruncate", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchmod
ABW_SYSCALL(SYS_fchmod, "fchmod", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fchown
ABW_SYSCALL(SYS_fchown, "fchown", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
#ifdef SYS_fallocate
ABW_SYSCALL(SYS_fallocate, "fallocate", ABW_ACT_FD_WRITE, 0, 0, 0, 0, 0, 0, ABW_POST_NONE)
#endif
