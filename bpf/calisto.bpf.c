/* Calisto kernel programs: three fentry hooks that observe connections, two iterators for executables and sockets,
 * and a cgroup_mkdir hook that reports new cgroups (F7). Observation only. */
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define AF_INET 2
#define AF_INET6 10
#define S_IFMT 00170000
#define S_IFSOCK 0140000
#define PARTS 8
#define PART_LEN 32
#define UDP_QUIET_NS 60000000000ULL

/* Wire records: layout and sizes are mirrored by calisto-core::net::event. */
struct conn_event {
	__u64 ts;
	__u64 cgroup;
	__u32 tgid;
	__u32 uid;
	__u16 family;
	__u16 port; /* host order */
	__u8 proto; /* 6 tcp, 17 udp */
	__u8 parts; /* path components filled, leaf first */
	__u8 pad[2];
	__u8 addr[16];
	__u64 exe_ino;
	char path[PARTS][PART_LEN];
};

struct task_record {
	__u32 tgid;
	__u32 pad;
	__u64 exe_ino;
	char path[256];
};

struct sock_record {
	__u32 tgid;
	__u32 uid;
	__u16 family;
	__u16 port; /* host order */
	__u8 proto;
	__u8 state;
	__u8 pad[2];
	__u8 addr[16]; /* local address */
};

/* A new cgroup: its id (the kernfs node id), level and last path component. */
#define CGROUP_NAME_LEN 64
struct cgroup_event {
	__u64 cgroup;
	__u32 level;
	__u32 pad;
	char name[CGROUP_NAME_LEN];
};

struct seen_key {
	__u64 cgroup;
	__u8 addr[16];
	__u16 port;
	__u8 proto;
	__u8 pad[5];
};

struct sa4 {
	__u16 family;
	__be16 port;
	__u8 addr[4];
};

struct sa6 {
	__u16 family;
	__be16 port;
	__u32 flow;
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* New cgroups go to a buffer of their own, so the connection records keep their F4 layout. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct seen_key);
	__type(value, __u64);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} loopback SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

static __always_inline int is_loopback(__u16 family, const __u8 *addr)
{
	if (family == AF_INET)
		return addr[0] == 127;
	for (int i = 0; i < 15; i++) {
		/* ::1 */
		if (addr[i] != 0)
			goto mapped;
	}
	if (addr[15] == 1)
		return 1;
mapped:
	/* ::ffff:127.0.0.0/104 */
	for (int i = 0; i < 10; i++) {
		if (addr[i] != 0)
			return 0;
	}
	return addr[10] == 0xff && addr[11] == 0xff && addr[12] == 127;
}

static __always_inline void count_loopback(__u64 cgroup)
{
	__u64 one = 1;
	__u64 *n = bpf_map_lookup_elem(&loopback, &cgroup);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		bpf_map_update_elem(&loopback, &cgroup, &one, BPF_ANY);
}

static __always_inline void count_dropped(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&dropped, &zero);
	if (n)
		__sync_fetch_and_add(n, 1);
}

/* Store the name of `d` as component `i` and return its parent; NULL ends the walk. */
static __always_inline struct dentry *fill_part(struct conn_event *e, int i, struct dentry *d)
{
	if (!d)
		return NULL;
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	bpf_probe_read_kernel_str(e->path[i], PART_LEN, name);
	e->parts = i + 1;
	struct dentry *parent = BPF_CORE_READ(d, d_parent);
	return parent == d ? NULL : parent;
}

/* Walk the dentry chain of the current task's executable, leaf first.
 *
 * Written out, not a loop: each write must go to a constant offset of the record. In a loop clang keeps the
 * index and the pointer in two registers, and the bound on the index says nothing of the pointer; kernel 7.4
 * refuses that write. scripts/build-bpf.sh rejects an object with a backward jump. */
static __always_inline void fill_exe(struct conn_event *e)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	if (!exe)
		return;
	e->exe_ino = BPF_CORE_READ(exe, f_inode, i_ino);
	struct dentry *d = BPF_CORE_READ(exe, f_path.dentry);
	_Static_assert(PARTS == 8, "one fill_part call per component");
	d = fill_part(e, 0, d);
	d = fill_part(e, 1, d);
	d = fill_part(e, 2, d);
	d = fill_part(e, 3, d);
	d = fill_part(e, 4, d);
	d = fill_part(e, 5, d);
	d = fill_part(e, 6, d);
	fill_part(e, 7, d);
}

static __always_inline int emit(__u8 proto, __u16 family, const __u8 *addr, __u16 port)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	if (is_loopback(family, addr)) {
		count_loopback(cgroup);
		return 0;
	}
	struct seen_key k = {};
	k.cgroup = cgroup;
	k.port = port;
	k.proto = proto;
	__builtin_memcpy(k.addr, addr, 16);
	__u64 now = bpf_ktime_get_ns();
	if (proto == 17) {
		__u64 *last = bpf_map_lookup_elem(&seen, &k);
		if (last && now - *last < UDP_QUIET_NS)
			return 0;
		bpf_map_update_elem(&seen, &k, &now, BPF_ANY);
	}
	struct conn_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_dropped();
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = now;
	e->cgroup = cgroup;
	e->tgid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->family = family;
	e->port = port;
	e->proto = proto;
	__builtin_memcpy(e->addr, addr, 16);
	fill_exe(e);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int from_sock(__u8 proto, struct sock *sk)
{
	__u8 addr[16] = {};
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	__u16 port = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET) {
		__u32 v4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(addr, &v4, 4);
	} else if (family == AF_INET6) {
		BPF_CORE_READ_INTO(&addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	} else {
		return 0;
	}
	if (port == 0)
		return 0;
	return emit(proto, family, addr, port);
}

static __always_inline int from_msg(struct sock *sk, struct msghdr *msg)
{
	void *name = BPF_CORE_READ(msg, msg_name);
	if (!name)
		return from_sock(17, sk);
	/* fentry runs before the kernel checks the length: bytes past it are stack garbage. */
	int namelen = BPF_CORE_READ(msg, msg_namelen);
	__u16 family = 0;
	bpf_probe_read_kernel(&family, sizeof(family), name);
	if (family == AF_INET && namelen >= 16 /* sizeof(struct sockaddr_in), as the kernel requires */) {
		struct sa4 sin = {};
		__u8 addr[16] = {};
		bpf_probe_read_kernel(&sin, sizeof(sin), name);
		__builtin_memcpy(addr, sin.addr, 4);
		if (sin.port == 0)
			return 0;
		return emit(17, family, addr, __builtin_bswap16(sin.port));
	}
	if (family == AF_INET6 && namelen >= (int)sizeof(struct sa6)) {
		struct sa6 sin6 = {};
		bpf_probe_read_kernel(&sin6, sizeof(sin6), name);
		if (sin6.port == 0)
			return 0;
		return emit(17, family, sin6.addr, __builtin_bswap16(sin6.port));
	}
	return 0;
}

SEC("fentry/tcp_connect")
int BPF_PROG(on_tcp_connect, struct sock *sk)
{
	return from_sock(6, sk);
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(on_udp_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return from_msg(sk, msg);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(on_udpv6_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return from_msg(sk, msg);
}

SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(on_cgroup_mkdir, struct cgroup *cgrp, const char *path)
{
	struct cgroup_event *e = bpf_ringbuf_reserve(&cgroups, sizeof(*e), 0);
	if (!e) {
		count_dropped();
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->cgroup = BPF_CORE_READ(cgrp, kn, id);
	e->level = BPF_CORE_READ(cgrp, level);
	bpf_probe_read_kernel_str(e->name, CGROUP_NAME_LEN, BPF_CORE_READ(cgrp, kn, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("iter/task")
int exe_by_task(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	struct task_record rec = {};
	if (!task || task->tgid != task->pid)
		return 0;
	struct mm_struct *mm = task->mm;
	if (!mm)
		return 0;
	struct file *file = mm->exe_file;
	if (!file)
		return 0;
	if (bpf_d_path(&file->f_path, rec.path, sizeof(rec.path)) < 0)
		return 0;
	rec.tgid = task->tgid;
	rec.exe_ino = file->f_inode->i_ino;
	bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
	return 0;
}

SEC("iter/task_file")
int socks_by_task(struct bpf_iter__task_file *ctx)
{
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	if (!task || !file)
		return 0;
	if ((file->f_inode->i_mode & S_IFMT) != S_IFSOCK)
		return 0;
	struct socket *sock = (struct socket *)file->private_data;
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	__u16 port = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (port == 0)
		return 0;
	struct sock_record rec = {};
	rec.tgid = task->tgid;
	rec.uid = task->cred->uid.val;
	rec.family = family;
	rec.port = port;
	rec.proto = BPF_CORE_READ(sk, sk_protocol);
	rec.state = BPF_CORE_READ(sk, __sk_common.skc_state);
	if (family == AF_INET) {
		__u32 v4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__builtin_memcpy(rec.addr, &v4, 4);
	} else {
		BPF_CORE_READ_INTO(&rec.addr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
	}
	bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
