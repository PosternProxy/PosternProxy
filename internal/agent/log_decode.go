package agent

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

func (p *AccessLogPagePayload) UnmarshalJSON(raw []byte) error {
	var wire struct {
		CommandID string           `json:"command_id"`
		Rows      json.RawMessage  `json:"rows"`
		Older     accesslog.Cursor `json:"older"`
		Newer     accesslog.Cursor `json:"newer"`
		Error     string           `json:"error"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	rows, err := decodeLogRecords[accesslog.Row](wire.Rows, accesslog.PageRowLimit)
	if err != nil {
		return err
	}
	*p = AccessLogPagePayload{CommandID: wire.CommandID, Rows: rows, Older: wire.Older, Newer: wire.Newer, Error: wire.Error}
	return nil
}

func (p *SecurityReportPayload) UnmarshalJSON(raw []byte) error {
	var wire struct {
		Events json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	events, err := decodeLogRecords[secevent.Event](wire.Events, secevent.BatchLimit)
	if err != nil {
		return err
	}
	p.Events = events
	return nil
}

func decodeLogRecords[T any](raw json.RawMessage, limit int) ([]T, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if start != json.Delim('[') {
		return nil, errors.New("invalid log record array")
	}
	var records []T
	// The envelope already validated the complete JSON value. Stop allocating
	// records at the protocol cap, even if the sender supplied a larger array.
	for decoder.More() && len(records) < limit {
		var record T
		if err := decoder.Decode(&record); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}
