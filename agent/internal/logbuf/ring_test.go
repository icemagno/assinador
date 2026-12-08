package logbuf

import (
	"strings"
	"testing"
	"time"
)

func TestRingCapacityAndChronologicalOrder(t *testing.T) {
	r := New(200, nil)
	for i := 1; i <= 250; i++ {
		r.Infof("test", "linha %d", i)
	}

	lines := r.Lines()
	if len(lines) != 200 {
		t.Fatalf("esperava 200 linhas, obteve %d", len(lines))
	}
	if !strings.Contains(lines[0].Message, "linha 51") {
		t.Fatalf("primeira linha esperada 'linha 51', obteve %q", lines[0].Message)
	}
	if !strings.Contains(lines[199].Message, "linha 250") {
		t.Fatalf("última linha esperada 'linha 250', obteve %q", lines[199].Message)
	}
}

func TestRingSanitizesNewlinesAndNotifiesSubscriber(t *testing.T) {
	r := New(10, nil)
	r.Infof("boot", "inicial")

	snap, ch, unsub := r.Subscribe()
	defer unsub()

	if len(snap) != 1 {
		t.Fatalf("snapshot esperado com 1 item, obteve %d", len(snap))
	}

	r.Warnf("auth", "linha1\nlinha2\r\nlinha3")

	select {
	case entry := <-ch:
		if strings.ContainsAny(entry.Message, "\r\n") {
			t.Fatalf("mensagem não deveria conter quebras de linha: %q", entry.Message)
		}
		if entry.Level != "WARN" {
			t.Fatalf("nível esperado WARN, obteve %s", entry.Level)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout esperando notificação do assinante")
	}

	for i := 0; i < 5; i++ {
		r.Errorf("err", "e-%d", i)
	}
}
