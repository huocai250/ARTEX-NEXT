package server

// Skill market (optimization 23): catalog of bundled/local skills that can be
// installed into skillDir with one click. Sources, in order:
//   - $ARTEX_SKILL_MARKET_DIR (operator-provided local catalog directory)
//   - ./skills (bundled with the repo/binary working directory)
// Install copies the skill directory; already-installed skills are listed
// with installable=false.

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/skill"
)

type skillMarketItem struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Version     string   `json:"version,omitempty"`
	Author      string   `json:"author,omitempty"`
	License     string   `json:"license,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Installable bool     `json:"installable"`
}

func (s *Server) skillMarketDirs() []string {
	var dirs []string
	if d := strings.TrimSpace(os.Getenv("ARTEX_SKILL_MARKET_DIR")); d != "" {
		dirs = append(dirs, d)
	}
	dirs = append(dirs, "skills")
	return dirs
}

// skillMarketCatalog scans catalog dirs; first occurrence of a name wins.
func (s *Server) skillMarketCatalog() ([]skillMarketItem, map[string]string) {
	items := []skillMarketItem{}
	srcByName := map[string]string{}
	for _, dir := range s.skillMarketDirs() {
		reg, err := skill.LoadDir(dir)
		if err != nil || reg == nil {
			continue
		}
		for _, sk := range reg.List() {
			name := sk.Name
			if sk.Dir != "" {
				name = filepath.Base(sk.Dir)
			}
			if name == "" {
				continue
			}
			if _, dup := srcByName[name]; dup {
				continue
			}
			srcByName[name] = sk.Dir
			_, statErr := os.Stat(filepath.Join(s.skillDir, name))
			items = append(items, skillMarketItem{
				Name:        name,
				Description: sk.Description,
				License:     sk.License,
				Installable: statErr != nil,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, srcByName
}

func (s *Server) fsSkillMarketCatalog(w http.ResponseWriter, r *http.Request) {
	items, _ := s.skillMarketCatalog()
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) fsSkillMarketInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !validSkillName(body.Name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	_, srcByName := s.skillMarketCatalog()
	src, ok := srcByName[body.Name]
	if !ok || src == "" {
		writeErr(w, 404, "skill not in catalog")
		return
	}
	dst := filepath.Join(s.skillDir, body.Name)
	if _, err := os.Stat(dst); err == nil {
		writeErr(w, 409, "skill already installed")
		return
	}
	files, err := copySkillDir(src, dst)
	if err != nil {
		_ = os.RemoveAll(dst)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"name": body.Name, "files": files})
}

func copySkillDir(src, dst string) (int, error) {
	files := 0
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil // skip symlinks/devices
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		files++
		return out.Close()
	})
	return files, err
}
