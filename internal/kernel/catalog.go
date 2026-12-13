package kernel

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Catalog holds validated Kernels and Goal Packs indexed by canonical ID, full ID, and short slug.
type Catalog struct {
	kernelsOrdered []*Kernel
	byKey          map[string]*Kernel
	packsOrdered   []*Pack
	packsByID      map[string]*Pack
	fsys           fs.FS
}

// LoadCatalogFromFS loads and validates all Kernels and Packs from an fs.FS (embedded or os.DirFS).
func LoadCatalogFromFS(fsys fs.FS) (*Catalog, error) {
	cat := &Catalog{
		byKey:     map[string]*Kernel{},
		packsByID: map[string]*Pack{},
		fsys:      fsys,
	}

	err := fs.WalkDir(fsys, "kernels", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || path.Base(p) != "SKILL.md" {
			return nil
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		k, err := ParseKernel(string(raw), p)
		if err != nil {
			return err
		}
		for _, key := range []string{k.ID, k.FullID, k.ShortSlug} {
			lower := strings.ToLower(key)
			if existing, dup := cat.byKey[lower]; dup && existing.ID != k.ID {
				return fmt.Errorf("duplicate kernel identifier %q between %s and %s", key, existing.SourcePath, k.SourcePath)
			}
			cat.byKey[lower] = k
		}
		cat.kernelsOrdered = append(cat.kernelsOrdered, k)
		return nil
	})
	if err != nil {
		return nil, err
	}

	if len(cat.kernelsOrdered) == 0 {
		return nil, fmt.Errorf("no kernels found under kernels/")
	}

	sort.Slice(cat.kernelsOrdered, func(i, j int) bool {
		return cat.kernelsOrdered[i].ID < cat.kernelsOrdered[j].ID
	})

	if _, statErr := fs.Stat(fsys, "packs"); statErr == nil {
		err = fs.WalkDir(fsys, "packs", func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(p, ".yaml") {
				return nil
			}
			raw, err := fs.ReadFile(fsys, p)
			if err != nil {
				return fmt.Errorf("read pack %s: %w", p, err)
			}
			var pk Pack
			dec := yaml.NewDecoder(strings.NewReader(string(raw)))
			dec.KnownFields(true)
			if err := dec.Decode(&pk); err != nil {
				return fmt.Errorf("parse pack %s: %w", p, err)
			}
			if !catalogName.MatchString(pk.ID) {
				return fmt.Errorf("pack %s has invalid id %q", p, pk.ID)
			}
			if _, exists := cat.packsByID[pk.ID]; exists {
				return fmt.Errorf("duplicate pack id %q in %s", pk.ID, p)
			}
			if len(pk.Kernels) == 0 {
				return fmt.Errorf("pack %q has no kernels", pk.ID)
			}
			canonicalList := make([]string, 0, len(pk.Kernels))
			seen := map[string]bool{}
			for _, kid := range pk.Kernels {
				resolved, ok := cat.GetKernel(kid)
				if !ok {
					return fmt.Errorf("pack %q references unknown kernel %q", pk.ID, kid)
				}
				if seen[resolved.ID] {
					return fmt.Errorf("pack %q lists duplicate kernel %q", pk.ID, resolved.ID)
				}
				seen[resolved.ID] = true
				canonicalList = append(canonicalList, resolved.ID)
			}
			pk.Kernels = canonicalList
			cat.packsByID[pk.ID] = &pk
			cat.packsOrdered = append(cat.packsOrdered, &pk)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Slice(cat.packsOrdered, func(i, j int) bool {
		if cat.packsOrdered[i].Order != cat.packsOrdered[j].Order {
			return cat.packsOrdered[i].Order < cat.packsOrdered[j].Order
		}
		return cat.packsOrdered[i].ID < cat.packsOrdered[j].ID
	})

	return cat, nil
}

// LoadCatalogFromDir loads a Kernel catalog from a filesystem directory path.
func LoadCatalogFromDir(dir string) (*Catalog, error) {
	return LoadCatalogFromFS(os.DirFS(dir))
}

func (c *Catalog) FS() fs.FS {
	return c.fsys
}

// GetKernel resolves a Kernel by canonical ID ("aws/enforce-ec2-imdsv2"), full ID ("aws-scp-enforce-ec2-imdsv2"), or short slug ("enforce-ec2-imdsv2").
func (c *Catalog) GetKernel(idOrSlug string) (*Kernel, bool) {
	k, ok := c.byKey[strings.ToLower(strings.TrimSpace(idOrSlug))]
	return k, ok
}

// ListKernels returns all Kernels, or the Kernels in packID (in pack manifest order) if packID != "".
func (c *Catalog) ListKernels(packID string) ([]*Kernel, error) {
	if strings.TrimSpace(packID) == "" {
		out := make([]*Kernel, len(c.kernelsOrdered))
		copy(out, c.kernelsOrdered)
		return out, nil
	}
	pk, ok := c.GetPack(packID)
	if !ok {
		return nil, fmt.Errorf("unknown pack %q", packID)
	}
	out := make([]*Kernel, 0, len(pk.Kernels))
	for _, kid := range pk.Kernels {
		if k, exists := c.GetKernel(kid); exists {
			out = append(out, k)
		}
	}
	return out, nil
}

func (c *Catalog) GetPack(id string) (*Pack, bool) {
	pk, ok := c.packsByID[strings.TrimSpace(id)]
	return pk, ok
}

func (c *Catalog) ListPacks() []*Pack {
	out := make([]*Pack, len(c.packsOrdered))
	copy(out, c.packsOrdered)
	return out
}

// ResolveSelection resolves a combination of packs and explicit kernel IDs while excluding deferred kernels.
func (c *Catalog) ResolveSelection(kernelIDs []string, packIDs []string, deferredIDs []string) ([]*Kernel, error) {
	deferred := map[string]bool{}
	for _, d := range deferredIDs {
		if k, ok := c.GetKernel(d); ok {
			deferred[k.ID] = true
		} else {
			deferred[strings.TrimSpace(d)] = true
		}
	}

	seen := map[string]bool{}
	var selected []*Kernel

	for _, pid := range packIDs {
		list, err := c.ListKernels(pid)
		if err != nil {
			return nil, err
		}
		for _, k := range list {
			if deferred[k.ID] || seen[k.ID] {
				continue
			}
			seen[k.ID] = true
			selected = append(selected, k)
		}
	}

	for _, kid := range kernelIDs {
		k, ok := c.GetKernel(kid)
		if !ok {
			return nil, fmt.Errorf("unknown kernel %q", kid)
		}
		if deferred[k.ID] || seen[k.ID] {
			continue
		}
		seen[k.ID] = true
		selected = append(selected, k)
	}

	return selected, nil
}
