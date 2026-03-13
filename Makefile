BPF_DIR = internal/bpf

all: generate-vmlinux generate-bpf

$(BPF_DIR)/vmlinux.h:
	@echo "--- Generating vmlinux.h ---"
	@bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(BPF_DIR)/vmlinux.h

generate-bpf: $(BPF_DIR)/vmlinux.h
	@echo "--- Generating eBPF Go files ---"
	@go generate $(BPF_DIR)/generate.go

build: generate-bpf
	@echo "--- Building the application ---"
	@go build -a -o ebpf-scanner ./cmd/scanner/

clean:
	@echo "--- Cleaning up generated files ---"
	@rm -f $(BPF_DIR)/vmlinux.h $(BPF_DIR)/*.o $(BPF_DIR)/*_bpfel.go
	@rm -f ebpf-scanner

.PHONY: all generate-bpf build clean