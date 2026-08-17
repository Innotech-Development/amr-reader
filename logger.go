package amrreader

import (
	"log"
	"log/slog"
)

type Logger struct {
	Enabled bool
}

func (l Logger) Info(msg string, args ...any) {
	if l.Enabled {
		slog.Info(msg, args...)
	}
}

// Warn logs even when the reader's logging is disabled.
//
// Info and Error are request tracing a caller can reasonably switch off. Warn is reserved for
// data the reader throws away, which has to reach someone or it is never found — callers run
// this library with Logger disabled, and that is exactly how a dropped quarter-hour row per day
// stayed invisible.
func (l Logger) Warn(msg string, args ...any) {
	slog.Warn(msg, args...)
}

func (l Logger) Error(msg string, args ...any) {
	if l.Enabled {
		slog.Error(msg, args...)
	}
}

func (l Logger) Fatal(v ...any) {
	if l.Enabled {
		log.Fatal(v...)
	}
}
