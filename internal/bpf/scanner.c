//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2

typedef struct conn_key {
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
} conn_key_t;

typedef struct conn_stat {
    u32 pid;
    u64 tx_bytes;
    u64 rx_bytes;
} conn_stat_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, conn_key_t);
    __type(value, conn_stat_t);
} connections SEC(".maps");

SEC("kprobe/tcp_sendmsg")
int tcp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (sk == NULL) {
        return 0;
    }
    size_t size = (size_t)PT_REGS_PARM3(ctx);

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    bpf_printk("tcp_sendmsg triggered: pid=%u, size=%lu\n", pid, size);

    if (size == 0) {
        return 0;
    }

    u16 family;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    if (family != AF_INET) {
        return 0;
    }

    conn_key_t key = {};
    bpf_probe_read_kernel(&key.saddr, sizeof(key.saddr), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&key.daddr, sizeof(key.daddr), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&key.sport, sizeof(key.sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&key.dport, sizeof(key.dport), &sk->__sk_common.skc_dport);

    conn_stat_t *stat = bpf_map_lookup_elem(&connections, &key);
    if (stat) {
        __sync_fetch_and_add(&stat->tx_bytes, size);
    } else {
        conn_stat_t new_stat = {.pid = pid, .tx_bytes = size, .rx_bytes = 0};
        bpf_map_update_elem(&connections, &key, &new_stat, BPF_ANY);
    }


    return 0;
}


SEC("kprobe/tcp_cleanup_rbuf")
int tcp_cleanup_rbuf(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (sk == NULL) {
        return 0;
    }

    u16 family;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    if (family != AF_INET) {
        return 0;
    }

    conn_key_t key = {};
    bpf_probe_read_kernel(&key.saddr, sizeof(key.saddr), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&key.daddr, sizeof(key.daddr), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&key.sport, sizeof(key.sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&key.dport, sizeof(key.dport), &sk->__sk_common.skc_dport);

    bpf_map_delete_elem(&connections, &key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";