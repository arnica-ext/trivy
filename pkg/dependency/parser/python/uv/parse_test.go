package uv

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestParser_Parse(t *testing.T) {
	tests := []struct {
		name     string
		file     string
		wantPkgs []ftypes.Package
		wantDeps []ftypes.Dependency
		wantErr  string
	}{
		{
			name:     "normal",
			file:     "testdata/uv_normal.lock",
			wantPkgs: uvNormal,
			wantDeps: uvNormalDeps,
		},
		{
			name:    "lockfile without root",
			file:    "testdata/uv_without_root.lock",
			wantErr: "uv lockfile must contain 1 root package",
		},
		{
			name:    "multiple roots",
			file:    "testdata/uv_multiple_roots.lock",
			wantErr: "uv lockfile must contain 1 root package",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open(tt.file)
			require.NoError(t, err)
			defer f.Close()

			p := NewParser()
			gotPkgs, gotDeps, err := p.Parse(f)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantPkgs, gotPkgs)
			assert.Equal(t, tt.wantDeps, gotDeps)
		})
	}
}

func TestParser_Workspaces(t *testing.T) {
	fixture, err := os.ReadFile("testdata/uv_workspace.lock")
	require.NoError(t, err)
	for _, tt := range []struct {
		name string
		root string
	}{
		{name: "virtual workspace"},
		{name: "workspace with a root project", root: `
[[package]]
name = "project"
version = "1"
source = { editable = "." }
dependencies = [{ name = "root-dep" }]

[[package]]
name = "root-dep"
version = "1"
`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lock := string(fixture)
			if tt.root != "" {
				lock = strings.Replace(lock, `members = ["app", "lib"]`, `members = ["project", "app", "lib"]`, 1) + tt.root
			}
			pkgs, deps, err := NewParser().Parse(strings.NewReader(lock))
			require.NoError(t, err)

			wantRelationships := map[string]ftypes.Relationship{
				"app": ftypes.RelationshipWorkspace, "lib": ftypes.RelationshipWorkspace,
				"shared": ftypes.RelationshipDirect, "optional": ftypes.RelationshipDirect,
				"test-runner": ftypes.RelationshipDirect, "lint": ftypes.RelationshipDirect,
				"transitive": ftypes.RelationshipIndirect, "dev-helper": ftypes.RelationshipIndirect,
			}
			wantEdges := map[string][]string{
				"app@1":         {"lib@1", "shared@1", "test-runner@1"},
				"lib@1":         {"optional@1", "shared@1"},
				"shared@1":      {"transitive@1"},
				"test-runner@1": {"lint@1"},
				"lint@1":        {"dev-helper@1"},
			}
			if tt.root != "" {
				wantRelationships["project"] = ftypes.RelationshipRoot
				wantRelationships["root-dep"] = ftypes.RelationshipDirect
				wantEdges["project@1"] = []string{"app@1", "lib@1", "lint@1", "root-dep@1", "shared@1"}
			}
			gotRelationships := map[string]ftypes.Relationship{}
			var dev []string
			for _, pkg := range pkgs {
				gotRelationships[pkg.Name] = pkg.Relationship
				if pkg.Dev {
					dev = append(dev, pkg.Name)
				}
			}
			gotEdges := map[string][]string{}
			for _, dep := range deps {
				gotEdges[dep.ID] = dep.DependsOn
			}
			assert.Equal(t, wantRelationships, gotRelationships)
			assert.ElementsMatch(t, []string{"test-runner", "lint", "dev-helper"}, dev)
			assert.Equal(t, wantEdges, gotEdges)
		})
	}
}

func TestParser_VersionedEdges(t *testing.T) {
	const lock = `
[manifest]
members = ["app"]
[manifest.dependency-groups]
test = [{ name = "split", specifier = "==3" }]

[[package]]
name = "app"
version = "1"
source = { virtual = "." }
dependencies = [{ name = "parent" }]

[[package]]
name = "parent"
version = "1"
dependencies = [
    { name = "split", version = "1", marker = "python_full_version < '3.10'" },
    { name = "split", version = "2", marker = "python_full_version >= '3.10'" },
]

[[package]]
name = "split"
version = "1"

[[package]]
name = "split"
version = "2"

[[package]]
name = "split"
version = "3"
`
	pkgs, deps, err := NewParser().Parse(strings.NewReader(lock))
	require.NoError(t, err)
	assert.ElementsMatch(t, []ftypes.Dependency{
		{ID: "parent@1", DependsOn: []string{"split@1", "split@2"}},
		{ID: "app@1", DependsOn: []string{"parent@1", "split@3"}},
	}, deps)
	for _, pkg := range pkgs {
		assert.Equal(t, pkg.ID == "split@3", pkg.Dev, pkg.ID)
		if pkg.Name == "split" {
			expected := ftypes.RelationshipIndirect
			if pkg.Dev {
				expected = ftypes.RelationshipDirect
			}
			assert.Equal(t, expected, pkg.Relationship, pkg.ID)
		}
	}
}
