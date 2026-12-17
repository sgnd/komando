package store

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// groupsOfByScan is what groupsOf was: every group is walked for each entry.
func groupsOfByScan(st *stored3, id string) []string {
	var gs []string
	for _, g := range st.groups {
		if slices.Contains(g.Members, id) {
			gs = append(gs, g.Name)
		}
	}
	slices.Sort(gs)
	return gs
}

// groupsOf gives what the walk of every group gave, for groups of any size, a
// member listed twice, a member of no group, and two groups of one name.
func TestGroupsOfEqualsTheWalkOfEveryGroup(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 20 {
		st := &stored3{groups: map[string]*Group{}}
		for i := range 1 + rng.IntN(12) {
			g := &Group{Name: fmt.Sprintf("g%d", rng.IntN(8))} // names repeat across groups
			for range rng.IntN(40) {
				g.Members = append(g.Members, fmt.Sprintf("id%d", rng.IntN(30))) // members repeat in a group
			}
			st.groups[fmt.Sprintf("gid%d", i)] = g
		}
		for i := range 35 { // ids 30 to 34 are in no group
			id := fmt.Sprintf("id%d", i)
			if got, want := st.groupsOf(id), groupsOfByScan(st, id); !slices.Equal(got, want) || (got == nil) != (want == nil) {
				t.Fatalf("round %d, %s: %v, want %v", round, id, got, want)
			}
		}
	}
	st := &stored3{groups: map[string]*Group{"x": {Name: "a", Members: []string{"m"}}}}
	got := st.groupsOf("m")
	got[0] = "changed" // the caller owns what it gets
	if st.groupsOf("m")[0] != "a" {
		t.Error("the answer shares memory with the index")
	}
}
