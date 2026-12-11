package model

import "testing"

// NGCO-204: adding an unnamed node to a list that already has worker-1 must
// yield worker-2, never a duplicate worker-1, and must fill the smallest free
// slot when names are non-contiguous.
func TestAssignNamesOffset(t *testing.T) {
	cases := []struct {
		name string
		in   []Node
		want []string
	}{
		{
			name: "append to existing worker-1",
			in:   []Node{{Name: "worker-1", MgmtIP: "10.0.0.48"}, {MgmtIP: "10.0.0.59"}},
			want: []string{"worker-1", "worker-2"},
		},
		{
			name: "all unnamed number from 1",
			in:   []Node{{MgmtIP: "10.0.0.1"}, {MgmtIP: "10.0.0.2"}},
			want: []string{"worker-1", "worker-2"},
		},
		{
			name: "fill the gap (worker-2 free)",
			in:   []Node{{Name: "worker-1", MgmtIP: "10.0.0.1"}, {Name: "worker-3", MgmtIP: "10.0.0.3"}, {MgmtIP: "10.0.0.9"}},
			want: []string{"worker-1", "worker-3", "worker-2"},
		},
		{
			name: "explicit names preserved",
			in:   []Node{{Name: "gpu-a", MgmtIP: "10.0.0.1"}, {MgmtIP: "10.0.0.2"}},
			want: []string{"gpu-a", "worker-1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes := tc.in
			assignNames(nodes, "worker")
			for i := range nodes {
				if nodes[i].Name != tc.want[i] {
					t.Errorf("node[%d] = %q, want %q", i, nodes[i].Name, tc.want[i])
				}
			}
		})
	}
}
