// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Phase 0 spike probe for the TigerGate CI runner sensor.
 *
 * Answers two questions on real CI runner kernels:
 *   1. Which hooks load and attach (tp_btf, fentry, fmod_ret, BPF-LSM, cgroup).
 *   2. Which enforcement primitive works: kill from the hook (bpf_send_signal),
 *      deny through fmod_ret on security_* functions, deny through BPF-LSM,
 *      deny on cgroup connect/sendmsg, drop on cgroup egress.
 *
 * This is test code for the spike, not the product sensor.
 * The licence string must be GPL-compatible: bpf_send_signal, bpf_d_path,
 * fmod_ret and LSM programs are GPL-only.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

typedef int pid_t;

/* Minimal kernel types. CO-RE relocates the field offsets against the
 * running kernel's BTF, so no vmlinux.h is needed and one object serves
 * x86_64 and arm64. */
struct task_struct {
	int tgid;
	struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct linux_binprm {
	const char *filename;
} __attribute__((preserve_access_index));

struct path {
	void *mnt;
	void *dentry;
} __attribute__((preserve_access_index));

struct file {
	struct path f_path;
} __attribute__((preserve_access_index));

struct kernel_siginfo;
struct cred;

/* Modes, set from user space before load. */
#define MODE_AUDIT 0
#define MODE_KILL 1
#define MODE_DENY 2

const volatile __u32 cfg_mode = MODE_AUDIT;
const volatile __u32 cfg_net_events = 0; /* 1: emit every connect, not only denied ones */

/* protected_pids flags */
#define GUARD_MEMORY 0x1 /* ptrace ATTACH, /proc/<pid>/mem, process_vm_readv */
#define GUARD_KILL 0x2   /* signals */
#define EXEMPT_CALLER 0x4 /* this process is never treated as an attacker */

#define PTRACE_MODE_READ 0x01
#define PTRACE_MODE_ATTACH 0x02
#define PTRACE_MODE_NOAUDIT 0x04

#define EPERM 1

/* Event kinds, actions and hook ids. Keep in sync with probe.go. */
#define EV_EXEC 1
#define EV_PTRACE 2
#define EV_FILE 3
#define EV_SIGNAL 4
#define EV_CONNECT 5
#define EV_PACKET 6

#define ACT_NONE 0
#define ACT_ALERT 1
#define ACT_KILLED 2
#define ACT_DENIED 3

#define H_EXEC_TP 1
#define H_PTRACE_FENTRY 2
#define H_PTRACE_FMODRET 3
#define H_PTRACE_LSM 4
#define H_FILE_FENTRY 5
#define H_FILE_FMODRET 6
#define H_FILE_LSM 7
#define H_KILL_FENTRY 8
#define H_KILL_FMODRET 9
#define H_KILL_LSM 10
#define H_CONNECT4 11
#define H_CONNECT4_BASIC 12
#define H_SENDMSG4 13
#define H_SENDMSG4_BASIC 14
#define H_CONNECT6 15
#define H_SKB_EGRESS 16

#define PATH_KEY 128

struct event {
	__u64 ts;      /* bpf_ktime_get_ns, CLOCK_MONOTONIC */
	__u64 cgroup;
	__u32 kind;
	__u32 action;
	__u32 hook;
	__u32 pid;     /* caller tgid */
	__u32 ppid;
	__u32 target;  /* target tgid, or destination port */
	__u32 arg;     /* ptrace mode, signal number, or protocol */
	__u32 addr4;   /* network byte order */
	__u8 addr6[16];
	char comm[16];
	char path[PATH_KEY];
};

struct pathkey {
	char p[PATH_KEY];
};

struct v4key {
	__u32 addr; /* network byte order */
	__u32 port; /* host byte order, 0 = any port */
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u32);
} protected_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct pathkey);
	__type(value, __u32);
} protected_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct v4key);
	__type(value, __u32);
} deny_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *v = bpf_map_lookup_elem(&drops, &zero);

	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline struct event *new_event(__u32 kind, __u32 hook, __u32 action)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		count_drop();
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_ns();
	e->kind = kind;
	e->hook = hook;
	e->action = action;
	return e;
}

/* Caller details for tracing and LSM programs. */
static __always_inline void fill_task(struct event *e)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();

	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(t, real_parent, tgid);
	e->cgroup = bpf_get_current_cgroup_id();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline __u32 pid_flags(__u32 tgid)
{
	__u32 *f = bpf_map_lookup_elem(&protected_pids, &tgid);

	return f ? *f : 0;
}

static __always_inline int caller_exempt(void)
{
	return pid_flags(bpf_get_current_pid_tgid() >> 32) & EXEMPT_CALLER;
}

/* ---------------------------------------------------------------- exec */

SEC("tp_btf/sched_process_exec")
int BPF_PROG(exec_tp, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	struct event *e = new_event(EV_EXEC, H_EXEC_TP, ACT_NONE);

	if (!e)
		return 0;
	fill_task(e);
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* -------------------------------------------------- runner memory guard */

static __always_inline void emit_simple(__u32 kind, __u32 hook, __u32 action,
					__u32 target, __u32 arg)
{
	struct event *e = new_event(kind, hook, action);

	if (!e)
		return;
	fill_task(e);
	e->target = target;
	e->arg = arg;
	bpf_ringbuf_submit(e, 0);
}

/* Telemetry for every non-NOAUDIT access check against a guarded process.
 * READ mode (/proc/<pid>/maps, environ) is reported, never killed or denied,
 * so ps and /proc/<pid>/stat readers are not affected. */
SEC("fentry/security_ptrace_access_check")
int BPF_PROG(ptrace_fentry, struct task_struct *child, unsigned int mode)
{
	__u32 target, action = ACT_ALERT;
	int attach = mode & PTRACE_MODE_ATTACH;

	if (mode & PTRACE_MODE_NOAUDIT)
		return 0;
	target = BPF_CORE_READ(child, tgid);
	if (!(pid_flags(target) & GUARD_MEMORY) || caller_exempt())
		return 0;
	if (attach && cfg_mode == MODE_DENY)
		return 0; /* the deny program reports it */
	if (attach && cfg_mode == MODE_KILL) {
		bpf_send_signal(9);
		action = ACT_KILLED;
	}
	emit_simple(EV_PTRACE, H_PTRACE_FENTRY, action, target, mode);
	return 0;
}

static __always_inline int ptrace_deny(struct task_struct *child, unsigned int mode, __u32 hook)
{
	__u32 target;

	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	target = BPF_CORE_READ(child, tgid);
	if (!(pid_flags(target) & GUARD_MEMORY) || caller_exempt())
		return 0;
	emit_simple(EV_PTRACE, hook, ACT_DENIED, target, mode);
	return -EPERM;
}

SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(ptrace_fmodret, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret)
		return ret;
	return ptrace_deny(child, mode, H_PTRACE_FMODRET);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(ptrace_lsm, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret)
		return ret;
	return ptrace_deny(child, mode, H_PTRACE_LSM);
}

/* ------------------------------------------------------ protected files */

static __always_inline int file_guarded(struct file *file, struct pathkey *k)
{
	long n;

	__builtin_memset(k, 0, sizeof(*k));
	n = bpf_d_path(&file->f_path, k->p, sizeof(k->p));
	if (n <= 0)
		return 0;
	/* bpf_d_path builds the path at the end of the buffer and moves it to
	 * the front, leaving stale bytes after the terminator. Zero them, or
	 * the hash-map key never matches. n includes the terminator. */
	for (int i = 0; i < PATH_KEY; i++) {
		if (i >= n)
			k->p[i] = 0;
	}
	if (!bpf_map_lookup_elem(&protected_files, k))
		return 0;
	return !caller_exempt();
}

static __always_inline void emit_file(__u32 hook, __u32 action, struct pathkey *k)
{
	struct event *e = new_event(EV_FILE, hook, action);

	if (!e)
		return;
	fill_task(e);
	__builtin_memcpy(e->path, k->p, sizeof(e->path));
	bpf_ringbuf_submit(e, 0);
}

SEC("fentry/security_file_open")
int BPF_PROG(file_fentry, struct file *file)
{
	struct pathkey k;
	__u32 action = ACT_ALERT;

	if (!file_guarded(file, &k))
		return 0;
	if (cfg_mode == MODE_DENY)
		return 0;
	if (cfg_mode == MODE_KILL) {
		bpf_send_signal(9);
		action = ACT_KILLED;
	}
	emit_file(H_FILE_FENTRY, action, &k);
	return 0;
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(file_fmodret, struct file *file, int ret)
{
	struct pathkey k;

	if (ret)
		return ret;
	if (!file_guarded(file, &k))
		return 0;
	emit_file(H_FILE_FMODRET, ACT_DENIED, &k);
	return -EPERM;
}

SEC("lsm/file_open")
int BPF_PROG(file_lsm, struct file *file, int ret)
{
	struct pathkey k;

	if (ret)
		return ret;
	if (!file_guarded(file, &k))
		return 0;
	emit_file(H_FILE_LSM, ACT_DENIED, &k);
	return -EPERM;
}

/* ------------------------------------------------------- signal guard */

static __always_inline int sig_watched(int sig)
{
	/* HUP, INT, QUIT, KILL, TERM, STOP. Signal 0 (existence check) passes. */
	return sig == 1 || sig == 2 || sig == 3 || sig == 9 || sig == 15 || sig == 19;
}

SEC("fentry/security_task_kill")
int BPF_PROG(kill_fentry, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred)
{
	__u32 target, action = ACT_ALERT;

	if (!sig_watched(sig))
		return 0;
	target = BPF_CORE_READ(p, tgid);
	if (!(pid_flags(target) & GUARD_KILL) || caller_exempt())
		return 0;
	if (cfg_mode == MODE_DENY)
		return 0;
	if (cfg_mode == MODE_KILL) {
		/* Kills the sender; the signal itself is still delivered. */
		bpf_send_signal(9);
		action = ACT_KILLED;
	}
	emit_simple(EV_SIGNAL, H_KILL_FENTRY, action, target, sig);
	return 0;
}

static __always_inline int kill_deny(struct task_struct *p, int sig, __u32 hook)
{
	__u32 target;

	if (!sig_watched(sig))
		return 0;
	target = BPF_CORE_READ(p, tgid);
	if (!(pid_flags(target) & GUARD_KILL) || caller_exempt())
		return 0;
	emit_simple(EV_SIGNAL, hook, ACT_DENIED, target, sig);
	return -EPERM;
}

SEC("fmod_ret/security_task_kill")
int BPF_PROG(kill_fmodret, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	return kill_deny(p, sig, H_KILL_FMODRET);
}

SEC("lsm/task_kill")
int BPF_PROG(kill_lsm, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	return kill_deny(p, sig, H_KILL_LSM);
}

/* ------------------------------------------------------------- network */

static __always_inline int v4_denied(__u32 addr, __u32 port)
{
	struct v4key k = { .addr = addr, .port = port };

	if (bpf_map_lookup_elem(&deny_v4, &k))
		return 1;
	k.port = 0;
	return bpf_map_lookup_elem(&deny_v4, &k) != NULL;
}

/* with_task: 1 uses the current-task helpers, which older kernels refuse in
 * cgroup programs; the *_basic programs are the fallback without them. */
static __always_inline int sock_v4(struct bpf_sock_addr *ctx, __u32 hook, int with_task)
{
	__u32 addr = ctx->user_ip4;
	__u32 port = bpf_ntohs((__u16)ctx->user_port);
	int denied = v4_denied(addr, port);
	struct event *e;

	if (!denied && !cfg_net_events)
		return 1;
	e = new_event(EV_CONNECT, hook,
		      denied ? (cfg_mode == MODE_AUDIT ? ACT_ALERT : ACT_DENIED) : ACT_NONE);
	if (e) {
		if (with_task) {
			e->pid = bpf_get_current_pid_tgid() >> 32;
			e->cgroup = bpf_get_current_cgroup_id();
			bpf_get_current_comm(e->comm, sizeof(e->comm));
		}
		e->addr4 = addr;
		e->target = port;
		e->arg = ctx->protocol;
		bpf_ringbuf_submit(e, 0);
	}
	if (denied && cfg_mode != MODE_AUDIT)
		return 0; /* connect/sendmsg fails with EPERM */
	return 1;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	return sock_v4(ctx, H_CONNECT4, 1);
}

SEC("cgroup/connect4")
int connect4_basic(struct bpf_sock_addr *ctx)
{
	return sock_v4(ctx, H_CONNECT4_BASIC, 0);
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	return sock_v4(ctx, H_SENDMSG4, 1);
}

SEC("cgroup/sendmsg4")
int sendmsg4_basic(struct bpf_sock_addr *ctx)
{
	return sock_v4(ctx, H_SENDMSG4_BASIC, 0);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	struct event *e;
	__u32 a0, a1, a2, a3;

	if (!cfg_net_events)
		return 1;
	e = new_event(EV_CONNECT, H_CONNECT6, ACT_NONE);
	if (!e)
		return 1;
	a0 = ctx->user_ip6[0];
	a1 = ctx->user_ip6[1];
	a2 = ctx->user_ip6[2];
	a3 = ctx->user_ip6[3];
	__builtin_memcpy(&e->addr6[0], &a0, 4);
	__builtin_memcpy(&e->addr6[4], &a1, 4);
	__builtin_memcpy(&e->addr6[8], &a2, 4);
	__builtin_memcpy(&e->addr6[12], &a3, 4);
	e->target = bpf_ntohs((__u16)ctx->user_port);
	e->arg = ctx->protocol;
	bpf_ringbuf_submit(e, 0);
	return 1;
}

/* Backstop on every IPv4 packet leaving any cgroup: catches raw sockets and
 * traffic that bypasses connect/sendmsg. Only port-0 (any port) entries apply. */
SEC("cgroup_skb/egress")
int skb_egress(struct __sk_buff *skb)
{
	struct v4key k = {};
	struct event *e;
	__u32 daddr;

	if (skb->protocol != bpf_htons(0x0800))
		return 1;
	if (bpf_skb_load_bytes(skb, 16, &daddr, sizeof(daddr)) < 0)
		return 1;
	k.addr = daddr;
	if (!bpf_map_lookup_elem(&deny_v4, &k))
		return 1;
	e = new_event(EV_PACKET, H_SKB_EGRESS, cfg_mode == MODE_AUDIT ? ACT_ALERT : ACT_DENIED);
	if (e) {
		e->addr4 = daddr;
		bpf_ringbuf_submit(e, 0);
	}
	return cfg_mode == MODE_AUDIT ? 1 : 0;
}
