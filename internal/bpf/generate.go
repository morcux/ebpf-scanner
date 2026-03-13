// go:build ignore

package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -type conn_key_t -type conn_stat_t Scanner scanner.c
