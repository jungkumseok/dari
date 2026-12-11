package client

import (
	"testing"
	"time"
)

// A reset can arrive on the control stream before its stream has been
// accepted. The stream is then dropped as soon as it is.
func TestResetBeforeAccept(t *testing.T) {
	var tab streamTable
	tab.reset(4)
	if tab.add(4, &relayed{}) {
		t.Fatal("a stream reset before it was accepted was kept")
	}
	if !tab.add(6, &relayed{}) {
		t.Fatal("a stream with no reset was dropped")
	}
	if len(tab.early) != 0 {
		t.Fatalf("early resets left: %v", tab.early)
	}
}

// Resets for streams that had already ended are forgotten after a minute.
func TestResetAfterEndForgotten(t *testing.T) {
	var tab streamTable
	tab.reset(2)
	tab.early[2] = time.Now().Add(-2 * earlyResetLife)
	tab.reset(8)
	if _, ok := tab.early[2]; ok || len(tab.early) != 1 {
		t.Fatalf("early resets: %v, want only 8", tab.early)
	}
}
