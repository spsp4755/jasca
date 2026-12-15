package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spsp4755/jasca/internal/trivy"
)

// Observations are review hints, never CVEs or evidence that a request succeeded.
type fileHint struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

const maxExtraPackages = 10_000

type fileChecks struct {
	review                      *scanReview
	jarBytes                    int
	sbom                        bundledSBOM
	hints                       []fileHint
	packages                    []trivy.Package
	skipped, unresolved, hidden int
	incompleteInventory         bool
}

func (c *fileChecks) hint(rel string, line int, msg string) {
	if len(c.hints) >= 30 {
		c.hidden++
		return
	}
	c.hints = append(c.hints, fileHint{rel, line, msg})
}

var (
	npmName   = regexp.MustCompile(`^(@[a-zA-Z0-9_-][\w.-]*/)?[a-zA-Z0-9_-][\w.-]*$`)
	npmPin    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[\w.-]+)?(\+[\w.-]+)?$`)
	pythonPin = regexp.MustCompile(`^([\w][\w.-]*)\s*==\s*([0-9]+(?:\.[0-9]+)+)\s*(?:#.*)?$`)
)

func (c *fileChecks) pin(rel, name, version string) {
	if len(c.packages) >= maxExtraPackages {
		c.incompleteInventory = true
		return
	}
	if len(name) > 214 || len(version) > 128 || !npmName.MatchString(name) || !npmPin.MatchString(version) {
		c.unresolved++
		return
	}
	c.packages = append(c.packages, trivy.Package{Name: name, Version: version, Ecosystem: "npm", Path: rel})
}

func (c *fileChecks) manifest(rel string, data []byte) {
	var m struct{ Dependencies, DevDependencies, OptionalDependencies map[string]string }
	if json.Unmarshal(data, &m) != nil {
		c.skipped++
		c.incompleteInventory = true
		return
	}
	for _, deps := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies} {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			c.pin(rel, name, deps[name])
		}
	}
}

func (c *fileChecks) mcp(rel string, data []byte, inventory bool) {
	type serverConfig struct {
		Command, URL string
		Args         []string
	}
	var m struct{ MCPServers, Servers map[string]serverConfig }
	if json.Unmarshal(data, &m) != nil || (m.MCPServers == nil && m.Servers == nil) {
		c.skipped++
		c.incompleteInventory = true
		return
	}
	for _, servers := range []map[string]serverConfig{m.MCPServers, m.Servers} {
		for _, key := range slices.Sorted(maps.Keys(servers)) {
			s := servers[key]
			if s.URL != "" {
				c.review.host(rel, 0, s.URL)
				c.hint(rel, 0, "MCP 서버 주소가 지정되어 있습니다. 연결 대상과 전송 권한을 확인하세요.")
			}
			if slices.Contains([]string{"sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"}, strings.ToLower(path.Base(strings.ReplaceAll(s.Command, "\\", "/")))) {
				c.review.add("permission", rel, 0, "MCP 셸 실행", "허용한 명령과 실행 권한을 확인하세요.")
			}
			if s.Command != "npx" && s.Command != "npx.cmd" {
				continue
			}
			c.hint(rel, 0, "MCP에서 npx를 실행합니다. 패키지 출처와 버전 고정 여부를 확인하세요.")
			if !inventory {
				continue
			}
			args := s.Args
			for len(args) > 0 && slices.Contains([]string{"-y", "--yes", "--no-install"}, args[0]) {
				args = args[1:]
			}
			if len(args) == 0 || strings.HasPrefix(args[0], "-") {
				c.unresolved++
				continue
			}
			i := strings.LastIndexByte(args[0], '@')
			if i <= 0 {
				c.unresolved++
				continue
			}
			c.pin(rel, args[0][:i], args[0][i+1:])
		}
	}
}

var requestPattern = regexp.MustCompile(`(?i)\b(curl|wget|invoke-webrequest|invoke-restmethod|fetch|requests\.(get|post)|axios\.(get|post))\b.*https?://`)

var hintRules = []struct {
	pattern *regexp.Regexp
	msg     string
}{
	{regexp.MustCompile(`(?i)\b(curl|wget)\b.*https?://[^|]*\|\s*(ba)?sh\b`), "다운로드 결과를 셸에 전달하는 패턴입니다. 실행 전 출처와 무결성 검증을 확인하세요."},
	{requestPattern, "HTTP 요청 코드가 있습니다. 대상 주소와 전송 데이터를 확인하세요."},
	{regexp.MustCompile(`(?i)(!\[[^\]]*\]\(|<(img|script|link|iframe)\b[^>]*(src|href)\s*=\s*["']?|url\(\s*["']?|@import\s+["'])(https?:)?//`), "원격 리소스 참조가 있습니다. 렌더링 시 네트워크가 필요한지 확인하세요."},
	{regexp.MustCompile(`(^|[\s"';&|\x60])(npx\s+|uv\s+sync\b|pip3?\s+install\b|npm\s+(install|ci)\b)`), "패키지 설치·실행 구문입니다. 내부 미러나 로컬 캐시가 필요한지 확인하세요."},
}

func inspectFiles(ctx context.Context, root string, inventory bool, known map[string]bool) (fileChecks, error) {
	return inspectWithReview(ctx, root, inventory, known, newReview(reviewRules{}, true), nil, nil)
}
func inspectWithReview(ctx context.Context, root string, inventory bool, known map[string]bool, v *scanReview, dirs, files []string) (fileChecks, error) {
	c := fileChecks{review: v}
	remaining := int64(32 << 20)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if err := v.hash(ctx, p, rel, false); err != nil {
			return err
		}
		if skipReview(rel, dirs, files) {
			if known != nil {
				known[rel] = true
			}
			v.add("excluded", rel, 0, "검사 제외 설정", "")
			return nil
		}
		name := strings.ToLower(d.Name())
		ext := path.Ext(name)
		java := slices.Contains(javaArchiveExts, ext)
		if java || ext == "" || slices.Contains([]string{".exe", ".dll", ".so", ".dylib", ".bin", ".node", ".pyd", ".sys"}, ext) || strings.Contains(name, ".so.") {
			if err := c.binaryFile(p, rel, java); err != nil {
				return err
			}
		}
		if strings.Contains("/"+rel, "/.git/") || strings.Contains("/"+rel, "/node_modules/") && name != "package.json" {
			return nil
		}
		meta := isMetadata(name)
		project := slices.Contains([]string{".csproj", ".fsproj", ".vbproj"}, path.Ext(name))
		manifest := name == "package.json"
		mcp := name == "mcp.json" || name == ".mcp.json" || name == "claude_desktop_config.json"
		python := strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
		if inventory && !manifest && !mcp && ext == ".json" {
			before := c.sbom.files
			missing := c.sbom.skipped + c.sbom.unknown
			if err := c.sbom.read(p, rel, name, v); err != nil {
				return err
			}
			if c.sbom.files != before {
				v.bomPaths[rel] = true
				v.mark(rel, inspected)
				if c.sbom.skipped+c.sbom.unknown > missing {
					v.add("gap", rel, 0, "SBOM 일부 미확인", "형식, 패키지 URL과 버전을 확인하세요.")
				}
				return nil
			}
		}
		if !meta && !reviewTextName(name) && ext != ".json" && !project && !manifest && !mcp && !python && name != "dockerfile" && !slices.Contains([]string{".md", ".sh", ".bash", ".ps1", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".css", ".yaml", ".yml"}, path.Ext(name)) {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		// Trivy may list only the application itself at package.json. That does not cover its dependencies.
		canAdd := inventory && (manifest || !known[rel]) && !strings.Contains("/"+rel, "/node_modules/")
		if st.Size() > 2<<20 || st.Size() > remaining {
			c.skipped++
			v.add("gap", rel, 0, "추가 텍스트 검사 생략", "크기, 총량 또는 이진 형식을 확인하세요.")
			if canAdd && (project || meta || mcp || python) {
				c.incompleteInventory = true
			}
			return nil
		}
		remaining -= st.Size()
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 {
			c.skipped++
			v.add("gap", rel, 0, "추가 텍스트 검사 생략", "크기, 총량 또는 이진 형식을 확인하세요.")
			if canAdd && (project || meta || mcp || python) {
				c.incompleteInventory = true
			}
			return nil
		}
		v.mark(rel, inspected)
		skipped := c.skipped
		unresolved := c.unresolved
		defer func() {
			if c.skipped > skipped {
				v.add("gap", rel, 0, "파일 해석 일부 실패", "형식을 확인하세요.")
			}
			if c.unresolved > unresolved {
				v.add("gap", rel, 0, fmt.Sprintf("버전 미확정 %d건", c.unresolved-unresolved), "잠금 파일 또는 설치된 패키지 목록을 함께 올려 주세요.")
			}
		}()
		if meta {
			c.metadata(rel, name, data, canAdd)
		}
		v.text(rel, name, data)
		if strings.Contains("/"+rel, "/node_modules/") {
			return nil
		}
		switch {
		case project:
			if canAdd && !known[path.Join(path.Dir(rel), "packages.lock.json")] {
				c.projectReferences(rel, data)
			}
			return nil
		case mcp:
			c.mcp(rel, data, canAdd)
			return nil
		case manifest && canAdd:
			locked := false
			for _, lock := range []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"} {
				if _, err := os.Stat(filepath.Join(filepath.Dir(p), lock)); err == nil {
					locked = true
					break
				}
			}
			if !locked {
				c.manifest(rel, data)
			}
		}
		line := 0
		for raw := range bytes.Lines(data) {
			line++
			if line%256 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			b := bytes.TrimSpace(raw)
			if len(b) == 0 || b[0] == '#' || bytes.HasPrefix(b, []byte("//")) {
				continue
			}
			if python {
				if canAdd {
					if m := pythonPin.FindSubmatch(b); m != nil && len(m[1]) <= 214 && len(m[2]) <= 128 && len(c.packages) < maxExtraPackages {
						c.packages = append(c.packages, trivy.Package{Name: string(m[1]), Version: string(m[2]), Ecosystem: "pypi", Path: rel})
					} else {
						c.unresolved++
					}
				}
				continue
			}
			for _, r := range hintRules {
				if r.pattern.Match(b) {
					c.hint(rel, line, r.msg)
					break
				}
			}
		}
		return nil
	})
	return c, err
}

func (c fileChecks) warnings() []string {
	var out []string
	if c.skipped > 0 {
		out = append(out, fmt.Sprintf("추가 파일 검사에서 크기·형식·검사 한도 때문에 파일 %d개를 확인하지 못했습니다.", c.skipped))
	}
	if c.unresolved > 0 {
		out = append(out, fmt.Sprintf("추가 의존성 검사에서 %d개 항목의 버전을 확정하지 못했습니다. 잠금 파일이나 설치된 패키지 목록을 함께 올려 주세요.", c.unresolved))
	}
	if c.incompleteInventory && len(c.packages) >= maxExtraPackages {
		out = append(out, "추가 패키지 검사 한도 10,000개에 도달했습니다.")
	}
	if c.hidden > 0 {
		out = append(out, fmt.Sprintf("코드 검토 단서 중 처음 30건만 표시합니다. 나머지 %d건은 생략했습니다.", c.hidden))
	}
	return out
}
