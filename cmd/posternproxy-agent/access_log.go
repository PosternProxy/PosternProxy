package main

import (
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

// accessLogResponder answers access-log requests off the agent's message
// loop, so a slow read never delays configuration. At most
// accesslog.MaxOutstanding requests run at once; further ones are answered
// with AccessLogErrBusy. Each answer is a KindAccessLogPage message sent to
// out, which the loop writes to the controller.
type accessLogResponder struct {
	path  string
	out   chan<- agent.Message
	slots chan struct{}
	// done stops pending answers once the connection they belong to ends.
	done    <-chan struct{}
	now     func() time.Time
	refused atomic.Uint64
	dropped atomic.Uint64
}

func newAccessLogResponder(path string, out chan<- agent.Message) *accessLogResponder {
	return &accessLogResponder{
		path:  path,
		out:   out,
		slots: make(chan struct{}, accesslog.MaxOutstanding),
		now:   time.Now,
	}
}

// Handle starts answering msg (KindAccessLogRequest) and returns at once.
func (r *accessLogResponder) Handle(msg agent.Message) {
	if r.ended() {
		return
	}
	select {
	case r.slots <- struct{}{}:
	default:
		r.refused.Add(1)
		r.send(msg.ID, agent.AccessLogPagePayload{Error: agent.AccessLogErrBusy})
		return
	}
	go func() {
		defer func() { <-r.slots }()
		r.send(msg.ID, r.answer(msg))
	}()
}

func (r *accessLogResponder) answer(msg agent.Message) agent.AccessLogPagePayload {
	var req agent.AccessLogRequestPayload
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
	}
	page, err := accesslog.Answer(r.path, req, r.now())
	switch {
	case errors.Is(err, accesslog.ErrInvalidCursor):
		return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidCursor}
	case errors.Is(err, accesslog.ErrInvalidQuery):
		return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
	case err != nil:
		log.Warn().Err(err).Msg("read access log")
		return agent.AccessLogPagePayload{Error: agent.AccessLogErrRead}
	}
	return agent.AccessLogPagePayload{Rows: page.Rows, Older: page.Older, Newer: page.Newer}
}

func (r *accessLogResponder) send(id string, p agent.AccessLogPagePayload) {
	if r.ended() {
		return
	}
	p.CommandID = id
	msg, err := agent.NewMessage(agent.KindAccessLogPage, p)
	if err != nil {
		log.Warn().Err(err).Msg("encode access-log page")
		return
	}
	msg.ID = id
	if p.Error != agent.AccessLogErrBusy {
		select {
		case r.out <- msg:
		case <-r.done:
		}
		return
	}
	select {
	case r.out <- msg:
	case <-r.done:
	default:
		r.dropped.Add(1)
	}
}

func (r *accessLogResponder) queueStats() agent.LogQueueStats {
	if r == nil {
		return agent.LogQueueStats{}
	}
	return agent.LogQueueStats{RequestsRefused: r.refused.Load(), ResponsesDropped: r.dropped.Load()}
}

// ended reports whether the connection this responder serves has closed, so
// nothing more is answered or queued for it.
func (r *accessLogResponder) ended() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}
