package tracer

import (
	"encoding/binary"
	"fmt"
	"net"

	"ebpf-scanner/internal/bpf"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

type ConnectionData struct {
	PID      uint32 `json:"pid"`
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Sport    uint16 `json:"sport"`
	Dport    uint16 `json:"dport"`
	TxBytes  uint64 `json:"tx_bytes"`
	RxBytes  uint64 `json:"rx_bytes"`
	LastSize uint64 `json:"last_size"`
}

type Tracer struct {
	objs  bpf.ScannerObjects
	links []link.Link
}

func New() (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock: %w", err)
	}

	var objs bpf.ScannerObjects
	if err := bpf.LoadScannerObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("failed to load eBPF objects: %w", err)
	}

	var links []link.Link

	kpSend, err := link.Kprobe("tcp_sendmsg", objs.TcpSendmsg, nil)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("failed to attach tcp_sendmsg: %w", err)
	}
	links = append(links, kpSend)

	kpClean, err := link.Kprobe("tcp_cleanup_rbuf", objs.TcpCleanupRbuf, nil)
	if err != nil {
		kpSend.Close()
		objs.Close()
		return nil, fmt.Errorf("failed to attach tcp_cleanup_rbuf: %w", err)
	}
	links = append(links, kpClean)

	return &Tracer{
		objs:  objs,
		links: links,
	}, nil
}

func (t *Tracer) GetStats() ([]ConnectionData, error) {
	var results []ConnectionData

	var key bpf.ScannerConnKeyT
	var stat bpf.ScannerConnStatT

	iter := t.objs.Connections.Iterate()
	for iter.Next(&key, &stat) {
		results = append(results, ConnectionData{
			PID:      stat.Pid,
			Src:      intToIP(key.Saddr).String(),
			Dst:      intToIP(key.Daddr).String(),
			Sport:    ntohs(key.Sport),
			Dport:    ntohs(key.Dport),
			TxBytes:  stat.TxBytes,
			RxBytes:  stat.RxBytes,
		})
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate over bpf map: %w", err)
	}

	return results, nil
}

func (t *Tracer) Close() {
	for _, l := range t.links {
		l.Close()
	}
	t.objs.Close()
}

func intToIP(ip uint32) net.IP {
	res := make(net.IP, 4)
	binary.LittleEndian.PutUint32(res, ip)
	return res
}

func ntohs(port uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, port)
	return binary.LittleEndian.Uint16(b)
}
