package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"ebpf-scanner/internal/api"
	"ebpf-scanner/internal/tracer"
)

func main() {
	log.Println("Starting eBPF TCP tracer...")

	// Ініціалізуємо трейсер з internal/tracer/tracer.go
	t, err := tracer.New()
	if err != nil {
		log.Fatalf("Failed to initialize tracer: %v", err)
	}
	defer t.Close()

	log.Println("Tracer initialized successfully. Probes are attached.")

	// Запускаємо API сервер
	server := api.NewServer(t)
	go server.Run(":8080")

	// Чекаємо на сигнал завершення
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	<-stopper

	log.Println("Received signal, shutting down...")
}
