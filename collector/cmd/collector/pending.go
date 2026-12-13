package main

import (
	"context"
	"sync/atomic"

	"github.com/devitex-soft/argus/collector/internal/model"
)

type queuedEvent struct {
	event model.Event
	ack   chan error
	bytes int64
}

// pendingQueue ограничивает число элементов канала и суммарный оценочный
// размер принятых событий, включая батч до завершения записи на диск.
type pendingQueue struct {
	events chan *queuedEvent
	limit  int64
	used   atomic.Int64
	// Одновременно места ждёт один отправитель. Следующие не забирают
	// освобождающиеся байты раньше уже ожидающего крупного события.
	turn     chan struct{}
	released chan struct{}
}

func newPendingQueue(rows, limit int) *pendingQueue {
	return &pendingQueue{
		events: make(chan *queuedEvent, rows), limit: int64(limit),
		turn: make(chan struct{}, 1), released: make(chan struct{}, 1),
	}
}

func (q *pendingQueue) enqueue(ctx context.Context, item queuedEvent) error {
	item.bytes = int64(item.event.ApproxSize())
	select {
	case <-ctx.Done():
		return ctx.Err()
	case q.turn <- struct{}{}:
	}
	defer func() { <-q.turn }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		used := q.used.Load()
		// Одно событие больше лимита проходит только через пустую очередь:
		// иначе оно навсегда задержит источник. Батчер сразу сбросит его на диск.
		if used == 0 || item.bytes <= q.limit-used {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-q.released:
		}
	}
	q.used.Add(item.bytes)
	select {
	case q.events <- &item:
		return nil
	case <-ctx.Done():
		q.release(item.bytes)
		return ctx.Err()
	}
}

func (q *pendingQueue) release(n int64) {
	q.used.Add(-n)
	// Сигнал лишь будит отправителя: остаток он всегда проверяет заново.
	select {
	case q.released <- struct{}{}:
	default:
	}
}
