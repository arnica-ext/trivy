package uv

import (
	"sort"

	"github.com/BurntSushi/toml"
	pep440 "github.com/aquasecurity/go-pep440-version"
	"github.com/samber/lo"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/set"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
)

type Lock struct {
	Manifest Manifest  `toml:"manifest"`
	Packages []Package `toml:"package"`
}

type Manifest struct {
	Members          []string                `toml:"members"`
	DependencyGroups map[string]Dependencies `toml:"dependency-groups"`
}

type packageIndex map[string][]Package

// Lockfile edges carry a version when a package name has multiple resolutions.
func (idx packageIndex) resolve(dep Dependency) []Package {
	matches := idx[dep.Name]
	if dep.Version != "" {
		return lo.Filter(matches, func(p Package, _ int) bool { return p.Version == dep.Version })
	}
	if len(matches) <= 1 || dep.Specifier == "" {
		return matches
	}
	// Virtual workspace groups store requirement specifiers rather than resolved edges.
	constraint, err := pep440.NewSpecifiers(dep.Specifier)
	if err != nil {
		return nil
	}
	return lo.Filter(matches, func(p Package, _ int) bool {
		v, err := pep440.Parse(p.Version)
		return err == nil && constraint.Check(v)
	})
}

func walkPackageDeps(pkg Package, packages packageIndex, visited set.Set[string]) {
	id := packageID(pkg.Name, pkg.Version)
	if visited.Contains(id) {
		return
	}
	visited.Append(id)
	for _, dep := range pkg.nonDevDeps() {
		for _, child := range packages.resolve(dep) {
			walkPackageDeps(child, packages, visited)
		}
	}
}

// Virtual workspaces have members but no package at ".".
func (l Lock) workspaces() (set.Set[string], error) {
	var hasRoot bool
	declared := set.New(l.Manifest.Members...)
	workspaces := set.New[string]()
	for _, pkg := range l.Packages {
		switch {
		case pkg.isRoot():
			if hasRoot {
				return nil, xerrors.New("uv lockfile must contain 1 root package")
			}
			hasRoot = true
		case declared.Contains(pkg.Name):
			workspaces.Append(packageID(pkg.Name, pkg.Version))
		}
	}
	if !hasRoot && workspaces.Size() == 0 {
		return nil, xerrors.New("uv lockfile must contain 1 root package")
	}
	return workspaces, nil
}

type Package struct {
	Name                 string                  `toml:"name"`
	Version              string                  `toml:"version"`
	Source               Source                  `toml:"source"`
	Dependencies         Dependencies            `toml:"dependencies"`
	DevDependencies      map[string]Dependencies `toml:"dev-dependencies"`
	OptionalDependencies map[string]Dependencies `toml:"optional-dependencies"`
}

func (p Package) directDeps() Dependencies {
	return append(p.nonDevDeps(), lo.Flatten(lo.Values(p.DevDependencies))...)
}

func (p Package) nonDevDeps() Dependencies {
	return append(lo.Flatten(lo.Values(p.OptionalDependencies)), p.Dependencies...)
}

type Dependencies []Dependency

func (d Dependencies) ids(packages packageIndex) set.Set[string] {
	ids := set.New[string]()
	for _, dep := range d {
		for _, pkg := range packages.resolve(dep) {
			ids.Append(packageID(pkg.Name, pkg.Version))
		}
	}
	return ids
}

// https://github.com/astral-sh/uv/blob/f7d647e81d7e1e3be189324b06024ed2057168e6/crates/uv-resolver/src/lock/mod.rs#L572-L579
func (p Package) isRoot() bool {
	return p.Source.Editable == "." || p.Source.Virtual == "."
}

type Source struct {
	Editable string `toml:"editable"`
	Virtual  string `toml:"virtual"`
}

type Dependency struct {
	Name      string `toml:"name"`
	Version   string `toml:"version"`
	Specifier string `toml:"specifier"`
}

type Parser struct{}

func NewParser() *Parser {
	return &Parser{}
}

func (p *Parser) Parse(r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	var lock Lock
	if _, err := toml.NewDecoder(r).Decode(&lock); err != nil {
		return nil, nil, xerrors.Errorf("failed to decode uv lock file: %w", err)
	}

	workspaces, err := lock.workspaces()
	if err != nil {
		return nil, nil, err
	}

	packages := packageIndex(lo.GroupBy(lock.Packages, func(pkg Package) string { return pkg.Name }))
	groupDeps := set.New[string]()
	for _, group := range lock.Manifest.DependencyGroups {
		groupDeps.Append(group.ids(packages).Items()...)
	}
	directDeps := groupDeps.Clone()
	prodDeps := set.New[string]()
	for _, pkg := range lock.Packages {
		if pkg.isRoot() || workspaces.Contains(packageID(pkg.Name, pkg.Version)) {
			directDeps.Append(pkg.directDeps().ids(packages).Items()...)
			walkPackageDeps(pkg, packages, prodDeps)
		}
	}

	var (
		pkgs ftypes.Packages
		deps ftypes.Dependencies
	)

	for _, pkg := range lock.Packages {
		pkgID := packageID(pkg.Name, pkg.Version)
		relationship := ftypes.RelationshipIndirect
		if pkg.isRoot() {
			relationship = ftypes.RelationshipRoot
		} else if workspaces.Contains(pkgID) {
			relationship = ftypes.RelationshipWorkspace
		} else if directDeps.Contains(pkgID) {
			relationship = ftypes.RelationshipDirect
		}

		pkgs = append(pkgs, ftypes.Package{
			ID:           pkgID,
			Name:         pkg.Name,
			Version:      pkg.Version,
			Relationship: relationship,
			Dev:          !prodDeps.Contains(pkgID),
		})

		depIDs := pkg.directDeps().ids(packages)
		if pkg.isRoot() {
			depIDs.Append(workspaces.Items()...)
			depIDs.Append(groupDeps.Items()...)
		}
		dependsOn := depIDs.Items()

		if len(dependsOn) > 0 {
			sort.Strings(dependsOn)
			deps = append(deps, ftypes.Dependency{
				ID:        pkgID,
				DependsOn: dependsOn,
			})
		}
	}

	sort.Sort(pkgs)
	sort.Sort(deps)
	return pkgs, deps, nil
}

func packageID(name, version string) string {
	return dependency.ID(ftypes.Uv, name, version)
}
