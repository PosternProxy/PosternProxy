package main

import (
	"encoding/json"
	"errors"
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
	done <-chan struct{}
	now  func() time.Time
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
	select {
	case r.slots <- struct{}{}:
	default:
		go r.send(msg.ID, agent.AccessLogPagePayload{Error: agent.AccessLogErrBusy})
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
	p.CommandID = id
	msg, err := agent.NewMessage(agent.KindAccessLogPage, p)
	if err != nil {
		log.Warn().Err(err).Msg("encode access-log page")
		return
	}
	msg.ID = id
	select {
	case r.out <- msg:
	case <-r.done:
	}
}
