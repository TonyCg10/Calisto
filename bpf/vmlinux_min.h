/* Only the kernel types and fields calisto.bpf.c reads; every struct is relocated against the running kernel's BTF. */
#ifndef CALISTO_VMLINUX_MIN_H
#define CALISTO_VMLINUX_MIN_H

#define __VMLINUX_H__
#include <linux/types.h>
#include <linux/bpf.h>

#define CO_RE __attribute__((preserve_access_index))

typedef __u32 u32;
typedef __u8 u8;
typedef __u16 u16;
typedef __u64 u64;

struct seq_file;

typedef struct { u32 val; } kuid_t;

struct in6_addr {
	union {
		__u8 u6_addr8[16];
		__u16 u6_addr16[8];
		__u32 u6_addr32[4];
	} in6_u;
} CO_RE;

struct qstr {
	const unsigned char *name;
} CO_RE;

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
} CO_RE;

struct path {
	struct dentry *dentry;
} CO_RE;

struct inode {
	__u16 i_mode;
	unsigned long i_ino;
} CO_RE;

struct file {
	struct path f_path;
	struct inode *f_inode;
	void *private_data;
} CO_RE;

struct mm_struct {
	struct file *exe_file;
} CO_RE;

struct cred {
	kuid_t uid;
} CO_RE;

struct task_struct {
	int pid;
	int tgid;
	struct mm_struct *mm;
	const struct cred *cred;
} CO_RE;

struct sock_common {
	union {
		struct {
			__be32 skc_daddr;
			__be32 skc_rcv_saddr;
		};
	};
	union {
		struct {
			__be16 skc_dport;
			__u16 skc_num;
		};
	};
	unsigned short skc_family;
	volatile unsigned char skc_state;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} CO_RE;

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
} CO_RE;

struct socket {
	struct sock *sk;
} CO_RE;

struct msghdr {
	void *msg_name;
	int msg_namelen;
} CO_RE;

struct kernfs_node {
	const char *name;
	u64 id;
} CO_RE;

struct cgroup {
	int level;
	struct kernfs_node *kn;
} CO_RE;

struct bpf_iter_meta {
	struct seq_file *seq;
	__u64 session_id;
	__u64 seq_num;
} CO_RE;

struct bpf_iter__task {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
} CO_RE;

struct bpf_iter__task_file {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
	__u32 fd;
	struct file *file;
} CO_RE;

#endif
