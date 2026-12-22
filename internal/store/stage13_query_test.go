package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAssignmentNodeQueryPlan(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "fixture.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	rows, e := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+remoteAssignmentListNode, "fixture", maxRemoteAssignments+1)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if e := rows.Scan(&id, &parent, &unused, &detail); e != nil {
			t.Fatal(e)
		}
		if strings.Contains(detail, "SEARCH remote_assignments USING INDEX remote_assignments_node") && strings.Contains(detail, "node_id=?") {
			found = true
		}
	}
	if e := rows.Err(); e != nil {
		t.Fatal(e)
	}
	if !found {
		t.Fatal("node-scoped list did not use node index")
	}
}
