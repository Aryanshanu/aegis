package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/jackc/pgx/v5"
)

// Scopes reported by verification.
const (
	ScopeFullLedger   = "full_ledger"   // every record in PostgreSQL, from genesis
	ScopeMemoryWindow = "memory_window" // the records this gateway holds in memory
)

// Break kinds.
const (
	BreakModified    = "modified"     // record_hash does not match the record's contents
	BreakMissing     = "missing"      // a position that must exist is absent (deletion or truncation)
	BreakFork        = "fork"         // two records name the same predecessor (inserted or replayed record)
	BreakCheckpoint  = "checkpoint"   // the record at a checkpointed position is not the checkpointed one
	BreakUnreachable = "unreachable"  // a record is not on any registered chain
	BreakUnknownRoot = "unregistered" // a chain starts at genesis but was never registered
)

// Anchor is an externally kept (position, record_hash) pair that must still be in the chain,
// for example a head_hash an operator copied from an earlier report.
type Anchor struct {
	Root     string `json:"root_hash,omitempty"` // empty: this gateway's chain
	Position int64  `json:"position"`
	Hash     string `json:"record_hash"`
}

// VerifyOptions tunes VerifyLedger.
type VerifyOptions struct {
	Anchors []Anchor
}

// ChainRange says which part of one chain was checked.
type ChainRange struct {
	Root         string `json:"root_hash,omitempty"`
	FromPosition int64  `json:"from_position"` // 1-based chain position of the first record checked
	ToPosition   int64  `json:"to_position"`   // position of the last record checked
	StartsAfter  string `json:"starts_after_hash"`
	HeadHash     string `json:"head_hash,omitempty"`
	HeadEventID  string `json:"head_event_id,omitempty"`
	ThisGateway  bool   `json:"written_by_this_gateway,omitempty"`
	References   int    `json:"references_checked"` // checkpoints, watermark and anchors compared
}

// Break locates the first problem found.
type Break struct {
	Kind     string `json:"kind"`
	Root     string `json:"root_hash,omitempty"`
	Position int64  `json:"position,omitempty"` // chain position of the first broken or missing record
	EventID  string `json:"event_id,omitempty"`
	RowID    int64  `json:"row_id,omitempty"` // aegis_audit_log.id, when the row exists
	Problem  string `json:"problem"`
}

// VerifyReport is the result of a verification run.
type VerifyReport struct {
	Valid         bool         `json:"valid"`
	Source        string       `json:"source"` // "postgres" or "memory"
	Scope         string       `json:"scope"`
	Checked       int64        `json:"checked"`                  // records whose hash and link were recomputed
	LedgerRecords int64        `json:"ledger_records,omitempty"` // rows in PostgreSQL when the run began
	Chains        []ChainRange `json:"chains"`
	Broken        *Break       `json:"broken,omitempty"`
	Attempts      int          `json:"attempts"`
	Note          string       `json:"note,omitempty"`
}

// VerifyWindow checks the in-memory window and that it ends at this gateway's chain head.
// It never reads PostgreSQL.
func (l *Logger) VerifyWindow(anchors []Anchor) VerifyReport {
	l.mu.Lock()
	evs := make([]models.AuditEvent, len(l.events))
	copy(evs, l.events)
	first, seq, head, root := l.firstSeq, l.seq, l.lastHash, l.root
	l.mu.Unlock()

	rep := VerifyReport{Valid: true, Source: "memory", Scope: ScopeMemoryWindow, Attempts: 1, Chains: []ChainRange{}}
	if l.pool != nil {
		rep.Note = "in-memory window only; PostgreSQL was not read"
	}
	if len(evs) == 0 {
		if seq > 0 {
			rep.Valid = false
			rep.Broken = &Break{Kind: BreakMissing, Root: root, Position: seq, Problem: "the window is empty but the chain head is at this position"}
		}
		return rep
	}
	if first > 1 && rep.Note == "" {
		rep.Note = fmt.Sprintf("positions 1-%d were evicted from memory and are not retained without PostgreSQL", first-1)
	}
	res := chain.Verify(evs)
	cr := ChainRange{Root: root, FromPosition: first, ToPosition: first + int64(res.Checked) - 1, StartsAfter: evs[0].PrevHash, ThisGateway: true}
	rep.Checked = int64(res.Checked)
	if !res.Valid {
		kind := BreakModified
		if res.BrokenAt > 0 && evs[res.BrokenAt].PrevHash != evs[res.BrokenAt-1].RecordHash {
			kind = BreakMissing
		}
		cr.ToPosition = first + int64(res.BrokenAt) - 1
		rep.Chains = append(rep.Chains, cr)
		rep.Valid = false
		rep.Broken = &Break{Kind: kind, Root: root, Position: first + int64(res.BrokenAt), EventID: res.BrokenID, Problem: res.Problem}
		return rep
	}
	last := evs[len(evs)-1]
	cr.HeadHash, cr.HeadEventID = last.RecordHash, last.EventID
	cr.References = 1
	end := first + int64(len(evs)) - 1
	if end != seq || last.RecordHash != head {
		rep.Chains = append(rep.Chains, cr)
		rep.Valid = false
		pos := end + 1
		if end >= seq {
			pos = seq
		}
		rep.Broken = &Break{Kind: BreakMissing, Root: root, Position: pos,
			Problem: fmt.Sprintf("window ends at position %d (%s) but this gateway's chain head is position %d (%s): newest records removed or replaced", end, last.RecordHash, seq, head)}
		return rep
	}
	for _, a := range anchors {
		if a.Root != "" && a.Root != root {
			continue
		}
		if a.Position < first || a.Position > end {
			rep.Note = "an anchor lies outside the in-memory window and was not checked; use scope=full"
			continue
		}
		cr.References++
		if got := evs[a.Position-first].RecordHash; got != a.Hash {
			rep.Chains = append(rep.Chains, cr)
			rep.Valid = false
			rep.Broken = &Break{Kind: BreakCheckpoint, Root: root, Position: a.Position, EventID: evs[a.Position-first].EventID,
				Problem: fmt.Sprintf("anchor says position %d is %s but the chain has %s", a.Position, a.Hash, got)}
			return rep
		}
	}
	rep.Chains = append(rep.Chains, cr)
	return rep
}

// VerifyLedger verifies the entire persisted ledger, streamed in pages from one
// PostgreSQL snapshot, so memory use does not grow with the ledger. Without PostgreSQL
// it verifies the in-memory window, which then is everything this gateway retains.
//
// A failed run is repeated once after a short pause: a record written concurrently can
// be committed before its predecessor, which looks like a gap for a moment. Tampering
// persists across both runs.
func (l *Logger) VerifyLedger(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	if l.pool == nil {
		rep := l.VerifyWindow(opts.Anchors)
		if rep.Note == "" {
			rep.Note = "no PostgreSQL ledger; the in-memory window is the whole retained chain"
		}
		return rep, nil
	}
	rep, err := l.verifyOnce(ctx, opts)
	if err != nil || rep.Valid {
		rep.Attempts = 1
		return rep, err
	}
	select {
	case <-ctx.Done():
		rep.Attempts = 1
		return rep, nil
	case <-time.After(l.retryDelay):
	}
	rep, err = l.verifyOnce(ctx, opts)
	rep.Attempts = 2
	return rep, err
}

// eventColumns lists the hashed columns in scan order; the CTE adds id and depth.
const eventColumns = `event_id, timestamp, agent_id, session_id, tool, target, risk_level, verdict, status_code,
	latency_ms, sanitized, redactions_count, ipi_detected, policy_allowed, anomaly_flagged, council_invoked, council_vetoed,
	kill_switch_triggered, output_quarantined, reasons, council_votes, payload_hash, prev_hash, record_hash`

func prefixed(p string) string {
	cols := strings.Split(eventColumns, ",")
	for i, c := range cols {
		cols[i] = p + strings.TrimSpace(c)
	}
	return strings.Join(cols, ", ")
}

// pageSQL returns up to $3 levels of the chain that follows the record hashed $1 (at
// position $2). On the first page of a chain $1 is genesis and $4 picks the chain's root.
var pageSQL = `WITH RECURSIVE c AS (
	SELECT a.id, ` + prefixed("a.") + `, $2::bigint + 1 AS d FROM aegis_audit_log a
	WHERE a.prev_hash = $1 AND ($4::text = '' OR a.record_hash = $4)
	UNION ALL
	SELECT a.id, ` + prefixed("a.") + `, c.d + 1 FROM aegis_audit_log a JOIN c ON a.prev_hash = c.record_hash
	WHERE c.d < $2::bigint + $3
) SELECT id, ` + eventColumns + `, d FROM c LIMIT $3 + 1`

type walkedRow struct {
	id    int64
	depth int64
	ev    models.AuditEvent
}

func scanWalked(rows pgx.CollectableRow) (walkedRow, error) {
	var w walkedRow
	var session, target *string
	ev := &w.ev
	err := rows.Scan(&w.id, &ev.EventID, &ev.Timestamp, &ev.AgentID, &session, &ev.Tool, &target, &ev.RiskLevel, &ev.Verdict, &ev.StatusCode,
		&ev.LatencyMs, &ev.Sanitized, &ev.RedactionsCount, &ev.IPIDetected, &ev.PolicyAllowed, &ev.AnomalyFlagged, &ev.CouncilInvoked, &ev.CouncilVetoed,
		&ev.KillSwitchTriggered, &ev.OutputQuarantined, &ev.Reasons, &ev.CouncilVotes, &ev.PayloadHash, &ev.PrevHash, &ev.RecordHash, &w.depth)
	if session != nil {
		ev.SessionID = *session
	}
	if target != nil {
		ev.Target = *target
	}
	return w, err
}

type ref struct {
	seq  int64
	hash string
	from string
}

func (l *Logger) verifyOnce(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	rep := VerifyReport{Valid: true, Source: "postgres", Scope: ScopeFullLedger, Chains: []ChainRange{}}

	// The watermark is read before the snapshot, so every record up to it is committed
	// and visible in the snapshot.
	l.mu.Lock()
	myRoot, wmSeq, wmHash := l.root, l.durSeq, l.durHash
	l.mu.Unlock()

	tx, err := l.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	// The walk is one index probe per record. Keep the planner on that plan even when
	// table statistics are stale (a hash join would scan the whole table per page).
	if _, err := tx.Exec(ctx, `SET LOCAL enable_hashjoin = off; SET LOCAL enable_mergejoin = off; SET LOCAL plan_cache_mode = force_custom_plan`); err != nil {
		return rep, err
	}

	if err := tx.QueryRow(ctx, `SELECT count(*) FROM aegis_audit_log`).Scan(&rep.LedgerRecords); err != nil {
		return rep, err
	}

	var roots []string
	if l.refs {
		rows, err := tx.Query(ctx, `SELECT root_hash FROM aegis_audit_chains ORDER BY created_at, root_hash`)
		if err != nil {
			return rep, err
		}
		if roots, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return rep, err
		}
		// A chain this gateway just started may not be registered yet.
		if myRoot != "" && !contains(roots, myRoot) {
			roots = append(roots, myRoot)
		}
	} else {
		rep.Note = "chain registry and checkpoints missing (apply deploy/init.sql): truncation is checked only against this gateway's memory"
		rows, err := tx.Query(ctx, `SELECT record_hash FROM aegis_audit_log WHERE prev_hash = $1 ORDER BY id`, chain.Genesis)
		if err != nil {
			return rep, err
		}
		if roots, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return rep, err
		}
	}

	for _, a := range opts.Anchors {
		if a.Root != "" && !contains(roots, a.Root) {
			rep.Valid = false
			rep.Broken = &Break{Kind: BreakMissing, Root: a.Root, Position: 1, Problem: "anchor names a chain that is not in the ledger"}
			return rep, nil
		}
		if a.Root == "" && myRoot == "" && len(roots) != 1 {
			return rep, errors.New("anchor without root_hash is ambiguous: this gateway has no chain yet and the ledger has several")
		}
	}

	for _, root := range roots {
		extra := map[int64]ref{}
		if root == myRoot && wmSeq > 0 {
			extra[wmSeq] = ref{wmSeq, wmHash, "this gateway's durable head"}
		}
		for _, a := range opts.Anchors {
			ar := a.Root
			if ar == "" {
				ar = myRoot
				if ar == "" {
					ar = roots[0]
				}
			}
			if ar == root {
				extra[a.Position] = ref{a.Position, a.Hash, "anchor"}
			}
		}
		cr, br, n, err := l.walkChain(ctx, tx, root, extra)
		cr.ThisGateway = root == myRoot
		rep.Checked += n
		if err != nil {
			return rep, err
		}
		rep.Chains = append(rep.Chains, cr)
		if br != nil {
			rep.Valid = false
			rep.Broken = br
			rep.Note = "verification stops at the first problem; later records and chains were not checked"
			return rep, nil
		}
	}

	if l.refs {
		var b Break
		err := tx.QueryRow(ctx, `SELECT a.id, a.event_id FROM aegis_audit_log a
			WHERE a.prev_hash = $1 AND NOT EXISTS (SELECT 1 FROM aegis_audit_chains c WHERE c.root_hash = a.record_hash)
			ORDER BY a.id LIMIT 1`, chain.Genesis).Scan(&b.RowID, &b.EventID)
		if err == nil {
			b.Kind, b.Position = BreakUnknownRoot, 1
			b.Problem = "a record starts a new chain at genesis that no gateway registered (forged chain)"
			rep.Valid, rep.Broken = false, &b
			return rep, nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return rep, err
		}
	}

	if rep.Checked < rep.LedgerRecords {
		b := Break{Kind: BreakUnreachable}
		err := tx.QueryRow(ctx, `SELECT a.id, a.event_id FROM aegis_audit_log a
			WHERE a.prev_hash <> $1 AND NOT EXISTS (SELECT 1 FROM aegis_audit_log p WHERE p.record_hash = a.prev_hash)
			ORDER BY a.id LIMIT 1`, chain.Genesis).Scan(&b.RowID, &b.EventID)
		switch {
		case err == nil:
			b.Problem = "the record's prev_hash matches no record: the record before it was deleted or edited"
		case errors.Is(err, pgx.ErrNoRows):
			b.Problem = "records exist that no chain reaches (fork or cycle of forged records)"
		default:
			return rep, err
		}
		b.Problem = fmt.Sprintf("%d of %d records are not on any chain; %s", rep.LedgerRecords-rep.Checked, rep.LedgerRecords, b.Problem)
		rep.Valid, rep.Broken = false, &b
	}
	return rep, nil
}

// walkChain verifies one chain from genesis, page by page.
func (l *Logger) walkChain(ctx context.Context, tx pgx.Tx, root string, extra map[int64]ref) (ChainRange, *Break, int64, error) {
	cr := ChainRange{Root: root, StartsAfter: chain.Genesis}
	var checked, pos int64
	prev := chain.Genesis
	page := int64(l.pageSize)

	// Stored checkpoints, read lazily in pages and in order.
	var cps []ref
	var cpAfter int64
	cpDone := !l.refs
	nextCP := func() (ref, bool, error) {
		if len(cps) == 0 && !cpDone {
			rows, err := tx.Query(ctx, `SELECT seq, record_hash FROM aegis_audit_checkpoints
				WHERE root_hash = $1 AND seq > $2 ORDER BY seq LIMIT $3`, root, cpAfter, page)
			if err != nil {
				return ref{}, false, err
			}
			for rows.Next() {
				var r ref
				if err := rows.Scan(&r.seq, &r.hash); err != nil {
					rows.Close()
					return ref{}, false, err
				}
				r.from = "checkpoint"
				cps = append(cps, r)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return ref{}, false, err
			}
			if int64(len(cps)) < page {
				cpDone = true
			}
			if len(cps) > 0 {
				cpAfter = cps[len(cps)-1].seq
			}
		}
		if len(cps) == 0 {
			return ref{}, false, nil
		}
		return cps[0], true, nil
	}

	brk := func(kind string, at int64, w *walkedRow, problem string) *Break {
		b := &Break{Kind: kind, Root: root, Position: at, Problem: problem}
		if w != nil {
			b.EventID, b.RowID = w.ev.EventID, w.id
		}
		return b
	}

	for {
		pick := ""
		if pos == 0 {
			pick = root
		}
		// Read the page first: one connection cannot run the checkpoint query while
		// page rows are still streaming. A page holds at most pageSize+1 rows.
		rows, err := tx.Query(ctx, pageSQL, prev, pos, page, pick)
		if err != nil {
			return cr, nil, checked, err
		}
		batch, err := pgx.CollectRows(rows, scanWalked)
		if err != nil {
			return cr, nil, checked, err
		}
		base := pos
		var bad *Break
		for i := range batch {
			w := &batch[i]
			if w.depth != pos+1 {
				bad = brk(BreakFork, w.depth, w, "two records name the same predecessor: a record was inserted or replayed")
				break
			}
			if chain.RecordHash(w.ev) != w.ev.RecordHash {
				bad = brk(BreakModified, w.depth, w, "record_hash does not match the record contents (record modified)")
				break
			}
			pos, prev = w.depth, w.ev.RecordHash
			checked++
			cr.HeadHash, cr.HeadEventID = w.ev.RecordHash, w.ev.EventID
			cr.FromPosition = 1
			cr.ToPosition = pos
			if r, ok := extra[pos]; ok {
				cr.References++
				if r.hash != w.ev.RecordHash {
					bad = brk(BreakCheckpoint, pos, w, fmt.Sprintf("%s says position %d is %s; the chain has %s (history rewritten from here)", r.from, pos, r.hash, w.ev.RecordHash))
					break
				}
			}
			for {
				r, ok, err := nextCP()
				if err != nil {
					return cr, nil, checked, err
				}
				if !ok || r.seq > pos {
					break
				}
				cps = cps[1:]
				cr.References++
				if r.seq == pos && r.hash != w.ev.RecordHash {
					bad = brk(BreakCheckpoint, pos, w, fmt.Sprintf("checkpoint says position %d is %s; the chain has %s (history rewritten from here)", pos, r.hash, w.ev.RecordHash))
					break
				}
			}
			if bad != nil {
				break
			}
		}
		if bad != nil {
			return cr, bad, checked, nil
		}
		if pos-base < page {
			break // end of chain
		}
	}

	// The chain has ended. Anything that says it went further means records were removed.
	want := int64(0)
	from := ""
	for s, r := range extra {
		if s > pos && s > want {
			want, from = s, r.from
		}
	}
	for {
		r, ok, err := nextCP()
		if err != nil {
			return cr, nil, checked, err
		}
		if !ok {
			break
		}
		cps = cps[1:]
		if r.seq >= want { // prefer naming the stored checkpoint
			want, from = r.seq, r.from
		}
	}
	if want > pos {
		problem := fmt.Sprintf("chain ends at position %d but the %s says position %d existed: records from position %d on were deleted", pos, from, want, pos+1)
		if pos == 0 {
			problem = fmt.Sprintf("the chain's first record is missing; the %s says position %d existed", from, want)
		}
		return cr, brk(BreakMissing, pos+1, nil, problem), checked, nil
	}
	if pos == 0 && l.refs {
		return cr, brk(BreakMissing, 1, nil, "the chain is registered but its first record is missing"), checked, nil
	}
	return cr, nil, checked, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
