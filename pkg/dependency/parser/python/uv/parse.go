package uv

import (
	"sort"

	"github.com/BurntSushi/toml"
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

func (l Lock) packages() map[string]Package {
	return lo.SliceToMap(l.Packages, func(pkg Package) (string, Package) {
		return pkg.Name, pkg
	})
}

func walkPackageDeps(pkg Package, packages map[string]Package, visited set.Set[string]) {
	if visited.Contains(pkg.Name) {
		return
	}
	visited.Append(pkg.Name)
	for depName := range pkg.nonDevDeps().Iter() {
		depPkg, exists := packages[depName]
		if !exists {
			continue
		}
		walkPackageDeps(depPkg, packages, visited)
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
			workspaces.Append(pkg.Name)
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

func (p Package) directDeps() set.Set[string] {
	deps := p.nonDevDeps()
	for _, groupDeps := range p.DevDependencies {
		deps.Append(groupDeps.toSet().Items()...)
	}
	return deps
}

func (p Package) nonDevDeps() set.Set[string] {
	deps := p.Dependencies.toSet()
	for _, groupDeps := range p.OptionalDependencies {
		deps.Append(groupDeps.toSet().Items()...)
	}
	return deps
}

type Dependencies []struct {
	Name string `toml:"name"`
}

func (d Dependencies) toSet() set.Set[string] {
	deps := set.New[string]()
	for _, dep := range d {
		deps.Append(dep.Name)
	}
	return deps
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
	Name string `toml:"name"`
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

	packages := lock.packages()
	groupDeps := set.New[string]()
	for _, group := range lock.Manifest.DependencyGroups {
		groupDeps.Append(group.toSet().Items()...)
	}
	directDeps := groupDeps.Clone()
	prodDeps := set.New[string]()
	for _, pkg := range lock.Packages {
		if pkg.isRoot() || workspaces.Contains(pkg.Name) {
			directDeps.Append(pkg.directDeps().Items()...)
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
		} else if workspaces.Contains(pkg.Name) {
			relationship = ftypes.RelationshipWorkspace
		} else if directDeps.Contains(pkg.Name) {
			relationship = ftypes.RelationshipDirect
		}

		pkgs = append(pkgs, ftypes.Package{
			ID:           pkgID,
			Name:         pkg.Name,
			Version:      pkg.Version,
			Relationship: relationship,
			Dev:          !prodDeps.Contains(pkg.Name),
		})

		dependsOn := make([]string, 0, len(pkg.Dependencies))

		depNames := pkg.directDeps()
		if pkg.isRoot() {
			depNames.Append(workspaces.Items()...)
			depNames.Append(groupDeps.Items()...)
		}
		for depName := range depNames.Iter() {
			depPkg, exists := packages[depName]
			if !exists {
				continue
			}
			dependsOn = append(dependsOn, packageID(depName, depPkg.Version))
		}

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
