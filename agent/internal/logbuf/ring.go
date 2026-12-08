package logbuf

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const DefaultCapacity = 200

// Entry representa uma linha estruturada do log interno do agente.
type Entry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Component string    `json:"component"`
	Message   string    `json:"message"`
	Formatted string    `json:"formatted"`
}

// Ring mantém um buffer circular em memória com capacidade fixa (padrão: 200 linhas)
// e notifica assinantes SSE em tempo real.
type Ring struct {
	mu       sync.RWMutex
	capacity int
	entries  []Entry
	head     int // próxima posição de escrita
	count    int
	seq      uint64
	mirror   io.Writer
	subs     map[chan Entry]struct{}
}

// New cria um Ring com a capacidade informada (usa DefaultCapacity se <= 0).
// Se mirror não for nil, cada linha formatada também é gravada nele (ex.: os.Stdout).
func New(capacity int, mirror io.Writer) *Ring {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Ring{
		capacity: capacity,
		entries:  make([]Entry, capacity),
		mirror:   mirror,
		subs:     make(map[chan Entry]struct{}),
	}
}

func (r *Ring) Infof(component, format string, args ...any) {
	r.log("INFO", component, fmt.Sprintf(format, args...))
}

func (r *Ring) Warnf(component, format string, args ...any) {
	r.log("WARN", component, fmt.Sprintf(format, args...))
}

func (r *Ring) Errorf(component, format string, args ...any) {
	r.log("ERROR", component, fmt.Sprintf(format, args...))
}

func (r *Ring) log(level, component, msg string) {
	// Sanitiza quebras de linha para garantir 1 evento = 1 linha no buffer.
	msg = strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " ")

	now := time.Now()
	formatted := fmt.Sprintf("%s [%s] [%s] %s", now.Format(time.RFC3339), level, component, msg)

	r.mu.Lock()
	r.seq++
	entry := Entry{
		Seq:       r.seq,
		Timestamp: now,
		Level:     level,
		Component: component,
		Message:   msg,
		Formatted: formatted,
	}
	r.entries[r.head] = entry
	r.head = (r.head + 1) % r.capacity
	if r.count < r.capacity {
		r.count++
	}

	if r.mirror != nil {
		_, _ = fmt.Fprintln(r.mirror, formatted)
	}

	for ch := range r.subs {
		select {
		case ch <- entry:
		default:
			// Assinante lento: descarta esta entrega em vez de bloquear o agente.
		}
	}
	r.mu.Unlock()
}

// Lines retorna um snapshot cronológico (da mais antiga para a mais nova) das linhas armazenadas.
func (r *Ring) Lines() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshotLocked()
}

func (r *Ring) snapshotLocked() []Entry {
	out := make([]Entry, 0, r.count)
	if r.count == 0 {
		return out
	}
	start := (r.head - r.count + r.capacity) % r.capacity
	for i := 0; i < r.count; i++ {
		out = append(out, r.entries[(start+i)%r.capacity])
	}
	return out
}

// Subscribe retorna o snapshot atual das linhas, um canal de novas entradas e uma função para cancelar a assinatura.
func (r *Ring) Subscribe() ([]Entry, <-chan Entry, func()) {
	ch := make(chan Entry, 64)
	r.mu.Lock()
	snapshot := r.snapshotLocked()
	r.subs[ch] = struct{}{}
	r.mu.Unlock()

	unsubscribe := func() {
		r.mu.Lock()
		if _, ok := r.subs[ch]; ok {
			delete(r.subs, ch)
			close(ch)
		}
		r.mu.Unlock()
	}
	return snapshot, ch, unsubscribe
}
