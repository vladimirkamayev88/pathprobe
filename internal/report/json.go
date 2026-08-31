package report

import (
	"encoding/json"
	"io"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

// WriteJSONLine emits one report as a single line, the shape a log pipeline
// wants from `pathprobe watch`.
func WriteJSONLine(w io.Writer, r probe.Report) error {
	enc := json.NewEncoder(w)
	return enc.Encode(r)
}
