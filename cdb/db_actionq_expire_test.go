package cdb

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"
)

// The action queue and the tables its readers join, reduced to the columns
// they use.
var actionQueueTestTables = []string{
	"CREATE TABLE action_queue (id int AUTO_INCREMENT PRIMARY KEY, status varchar(1) DEFAULT 'W', command text NOT NULL," +
		" date_queued timestamp NOT NULL DEFAULT current_timestamp(), date_dequeued timestamp NOT NULL DEFAULT '0000-00-00 00:00:00'," +
		" ret int, stdout text, stderr text, action_type varchar(8), user_id int, form_id int, connect_to varchar(128)," +
		" node_id char(36) CHARACTER SET ascii DEFAULT '', svc_id char(36) CHARACTER SET ascii DEFAULT '', expires_at datetime NULL)",
	"CREATE TABLE nodes (node_id char(36) CHARACTER SET ascii PRIMARY KEY, nodename varchar(60), cluster_id char(36) DEFAULT '')",
	"CREATE TABLE services (svc_id char(36) CHARACTER SET ascii PRIMARY KEY, svcname varchar(255))",
}

func actionStatus(t *testing.T, db *sql.DB, id int64) (status string, stderr sql.NullString) {
	t.Helper()
	if err := db.QueryRow("SELECT status, stderr FROM action_queue WHERE id = ?", id).Scan(&status, &stderr); err != nil {
		t.Fatal(err)
	}
	return
}

// TestActionDeadline checks an action queued with a timeout is handed out to
// its agent before its deadline only, cancelled past it, and that a
// cancellation or a hand out loses to the one that came first.
func TestActionDeadline(t *testing.T) {
	db := testMariaDB(t, actionQueueTestTables...)
	odb := testDashboardDB(db)
	ctx := context.Background()
	testExec(t, db, "INSERT INTO nodes (node_id, nodename) VALUES ('n1', 'node1'), ('n2', 'node2')")

	// No timeout, no deadline; a timeout, a deadline from the database clock.
	plain, err := odb.EnqueueNodeAction(ctx, "n1", ActionQTypeFeed, "pushasset", "node1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	timed, err := odb.EnqueueNodeAction(ctx, "n1", ActionQTypeFeed, "reboot", "node1", nil, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var left sql.NullInt64
	if err := db.QueryRow("SELECT TIMESTAMPDIFF(SECOND, NOW(), expires_at) FROM action_queue WHERE id = ?", plain).Scan(&left); err != nil || left.Valid {
		t.Errorf("no timeout: deadline in %v %v, want none", left, err)
	}
	if err := db.QueryRow("SELECT TIMESTAMPDIFF(SECOND, NOW(), expires_at) FROM action_queue WHERE id = ?", timed).Scan(&left); err != nil || left.Int64 < 118 || left.Int64 > 120 {
		t.Errorf("2m timeout: deadline in %v %v, want 2m", left, err)
	}

	// Past its deadline, the reboot is not handed out, with the other action
	// of the node, nor announced to the cluster.
	testExec(t, db, fmt.Sprintf("UPDATE action_queue SET date_queued = NOW() - INTERVAL 121 SECOND, expires_at = NOW() - INTERVAL 1 SECOND WHERE id = %d", timed))
	l, err := odb.ActionQTakeForNodeID(ctx, "n1", ActionQTypeFeed)
	if err != nil || len(l) != 1 || int64(l[0].ID) != plain {
		t.Fatalf("taken %+v %v, want the action with no deadline only", l, err)
	}
	if status, _ := actionStatus(t, db, plain); status != "S" {
		t.Errorf("the action taken is %s, want S", status)
	}
	if status, _ := actionStatus(t, db, timed); status != "W" {
		t.Errorf("the reboot past its deadline is %s, want W until the task cancels it", status)
	}
	// ... and cancelled, with why.
	expired, err := odb.ExpireActions(ctx)
	if err != nil || len(expired) != 1 || expired[0].ID != timed || expired[0].NodeID != "n1" || expired[0].Command != "reboot" {
		t.Fatalf("expired %+v %v, want the reboot", expired, err)
	}
	if status, stderr := actionStatus(t, db, timed); status != "C" || !stderr.Valid || stderr.String == "" {
		t.Errorf("the reboot is %s %q, want C with the reason", status, stderr.String)
	}
	if expired, err := odb.ExpireActions(ctx); err != nil || len(expired) != 0 {
		t.Errorf("expired again %+v %v", expired, err)
	}

	// Queued again, it gets its two minutes anew.
	if moved, err := odb.UpdateActionStatus(ctx, timed, "C", "W", true); err != nil || !moved {
		t.Fatalf("redo: %v %v", moved, err)
	}
	if err := db.QueryRow("SELECT TIMESTAMPDIFF(SECOND, NOW(), expires_at) FROM action_queue WHERE id = ?", timed).Scan(&left); err != nil || left.Int64 < 118 || left.Int64 > 120 {
		t.Errorf("redo: deadline in %v %v, want 2m", left, err)
	}
	// Taken by the agent, it is no longer cancelled by a user who read it
	// waiting, nor by its deadline right after.
	if l, err := odb.ActionQTakeForNodeID(ctx, "n1", ActionQTypeFeed); err != nil || len(l) != 1 || int64(l[0].ID) != timed {
		t.Fatalf("taken %+v %v, want the reboot", l, err)
	}
	if moved, err := odb.UpdateActionStatus(ctx, timed, "W", "C", false); err != nil || moved {
		t.Errorf("cancel of an action taken meanwhile: %v %v, want refused", moved, err)
	}
	testExec(t, db, fmt.Sprintf("UPDATE action_queue SET expires_at = NOW() - INTERVAL 5 SECOND WHERE id = %d", timed))
	if expired, err := odb.ExpireActions(ctx); err != nil || len(expired) != 0 {
		t.Errorf("expired %+v %v: the agent just took it", expired, err)
	}
	// Never reported running long after its deadline: not sent again, nor
	// cancelled, the node it takes down closing it when it boots or goes
	// silent.
	testExec(t, db, fmt.Sprintf("UPDATE action_queue SET expires_at = NOW() - INTERVAL 5 MINUTE, date_queued = NOW() - INTERVAL 7 MINUTE WHERE id = %d", timed))
	if l, err := odb.ActionQTakeForNodeID(ctx, "n1", ActionQTypeFeed); err != nil || len(l) != 0 {
		t.Errorf("sent again %+v %v", l, err)
	}
	if expired, err := odb.ExpireActions(ctx); err != nil || len(expired) != 0 {
		t.Errorf("expired %+v %v, want the reboot handed out left to its close", expired, err)
	}
	// Running, it is left alone whatever its deadline.
	testExec(t, db, fmt.Sprintf("UPDATE action_queue SET status = 'R' WHERE id = %d", timed))
	if expired, err := odb.ExpireActions(ctx); err != nil || len(expired) != 0 {
		t.Errorf("expired %+v %v: it runs", expired, err)
	}
}

// TestActionDeadlineRace hands actions out to agents while their deadline
// passes and they get cancelled: each one ends either handed out or
// cancelled, never both nor neither.
func TestActionDeadlineRace(t *testing.T) {
	db := testMariaDB(t, actionQueueTestTables...)
	odb := testDashboardDB(db)
	ctx := context.Background()
	const nodes = 40
	for i := 0; i < nodes; i++ {
		testExec(t, db, fmt.Sprintf("INSERT INTO nodes (node_id, nodename) VALUES ('n%d', 'node%d')", i, i))
	}
	// Three actions a node, their deadline one to two seconds away.
	testExec(t, db, "INSERT INTO action_queue (node_id, action_type, command, expires_at)"+
		" SELECT n.node_id, 'feed', 'reboot', NOW() + INTERVAL 2 SECOND FROM nodes n, (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3) k")

	var (
		mu        sync.Mutex
		taken     = map[int64]int{}
		cancelled = map[int64]int{}
		wg        sync.WaitGroup
	)
	stop := time.Now().Add(4 * time.Second)
	for i := 0; i < nodes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// The agents ask at their own time, around the deadline.
			time.Sleep(time.Duration(400+i*50) * time.Millisecond)
			for time.Now().Before(stop) {
				l, err := odb.ActionQTakeForNodeID(ctx, fmt.Sprintf("n%d", i), ActionQTypeFeed)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				for _, a := range l {
					taken[int64(a.ID)]++
				}
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		}(i)
	}
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				l, err := odb.ExpireActions(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				for _, a := range l {
					cancelled[a.ID]++
				}
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	wg.Wait()

	rows, err := db.Query("SELECT id, status FROM action_queue")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var nTaken, nCancelled int
	for rows.Next() {
		var id int64
		var status string
		if err := rows.Scan(&id, &status); err != nil {
			t.Fatal(err)
		}
		switch {
		case taken[id] == 1 && cancelled[id] == 0 && status == "S":
			nTaken++
		case taken[id] == 0 && cancelled[id] == 1 && status == "C":
			nCancelled++
		default:
			t.Errorf("action %d: handed out %d times, cancelled %d times, status %s", id, taken[id], cancelled[id], status)
		}
	}
	if nTaken+nCancelled != 3*nodes {
		t.Errorf("%d handed out + %d cancelled, want %d actions", nTaken, nCancelled, 3*nodes)
	}
	if nTaken == 0 || nCancelled == 0 {
		t.Logf("no contention this run: %d handed out, %d cancelled", nTaken, nCancelled)
	}
	t.Logf("%d handed out, %d cancelled", nTaken, nCancelled)
}
