package vuln

import (
	"context"
	"log"
	"sync"
	"time"
)

// Pool executes vulnerability matching asynchronously outside the snapshot
// ingest transaction with bounded workers, deduplicated queueing, and
// per-subject timeouts (§6.5, §11).
type Pool struct {
	engine  *Engine
	timeout time.Duration

	mu      sync.Mutex
	queued  map[string]bool
	ch      chan poolJob
	wg      sync.WaitGroup
	stopped bool
}

type poolJob struct {
	subject string
	cause   string
}

// NewPool creates and starts a bounded async vulnerability matcher pool.
func NewPool(engine *Engine, workers, queueSize int, perSubjectTimeout time.Duration) *Pool {
	if workers <= 0 {
		workers = 4
	}
	if queueSize <= 0 {
		queueSize = 256
	}
	if perSubjectTimeout <= 0 {
		perSubjectTimeout = 10 * time.Second
	}
	p := &Pool{
		engine:  engine,
		timeout: perSubjectTimeout,
		queued:  make(map[string]bool),
		ch:      make(chan poolJob, queueSize),
	}
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	return p
}

// Enqueue schedules subject for async vulnerability matching. Duplicate queued
// requests for the same subject are coalesced; returns false if the queue is full.
func (p *Pool) Enqueue(subject, cause string) bool {
	p.mu.Lock()
	if p.stopped || p.queued[subject] {
		p.mu.Unlock()
		return false
	}
	select {
	case p.ch <- poolJob{subject: subject, cause: cause}:
		p.queued[subject] = true
		p.mu.Unlock()
		return true
	default:
		p.mu.Unlock()
		return false
	}
}

// Close drains pending jobs and waits for all workers to finish.
func (p *Pool) Close() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.stopped = true
	close(p.ch)
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Pool) worker() {
	defer p.wg.Done()
	for job := range p.ch {
		p.mu.Lock()
		delete(p.queued, job.subject)
		p.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
		if err := p.engine.EvaluateSubject(ctx, job.subject, job.cause); err != nil {
			log.Printf("vuln match %s: %v", job.subject, err)
		}
		cancel()
	}
}
