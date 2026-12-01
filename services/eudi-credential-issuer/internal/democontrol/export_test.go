package democontrol

import (
	"context"
	"time"
)

// DropSchema removes the test schema.
func (p *PostgresEvents) DropSchema(ctx context.Context) {
	_, _ = p.pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+p.schema+` CASCADE`)
}

// SetWriteTimeout shortens the deadline of the timeline writes in tests.
func (l *EventLog) SetWriteTimeout(d time.Duration) { l.timeout = d }
