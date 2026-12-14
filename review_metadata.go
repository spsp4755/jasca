package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/textproto"
	"path"
	"regexp"
	"strings"

	"github.com/spsp4755/jasca/internal/trivy"
)

var metadataName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}$`)
var artifactVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)+(?:[-+.a-zA-Z0-9_]+)?$`)

func isMetadata(name string) bool {
	switch name {
	case "manifest.json", "plugin.json", "plugin.xml", "manifest.mf", "metadata", "pkg-info", "pom.properties", "extension.vsixmanifest", "package.json", "composer.json", "pom.xml":
		return true
	}
	return strings.HasSuffix(name, ".nuspec")
}

func (c *fileChecks) metadata(rel, name string, data []byte, inventory bool) {
	v := c.review
	fail := func() {
		v.add("gap", rel, 0, "메타데이터 해석 실패", "형식 또는 문자 인코딩을 확인하세요.")
		if inventory {
			c.incompleteInventory = true
		}
	}
	plugin := func(kind, id, version string) {
		if id != "" {
			v.add("plugin", rel, 0, kind+" · "+id, version)
		}
	}
	add := func(eco, id, ver string) {
		if !inventory {
			return
		}
		if !metadataName.MatchString(id) || !artifactVersion.MatchString(ver) || len(ver) > 120 || len(c.packages) >= maxExtraPackages {
			c.unresolved++
			return
		}
		c.packages = append(c.packages, trivy.Package{Name: id, Version: ver, Ecosystem: eco, Path: rel})
	}
	switch name {
	case "manifest.json":
		var m struct {
			Name, Version   string
			ManifestVersion int `json:"manifest_version"`
			Permissions     []json.RawMessage
			HostPermissions []string `json:"host_permissions"`
			UpdateURL       string   `json:"update_url"`
		}
		if json.Unmarshal(data, &m) != nil {
			fail()
			return
		}
		if m.ManifestVersion == 0 {
			return
		}
		plugin("브라우저 확장", m.Name, m.Version)
		if m.UpdateURL != "" {
			v.host(rel, 0, m.UpdateURL)
		}
		for _, raw := range m.Permissions {
			var perm string
			if json.Unmarshal(raw, &perm) == nil {
				m.HostPermissions = append(m.HostPermissions, perm)
			}
		}
		for _, p := range m.HostPermissions {
			switch p {
			case "nativeMessaging", "cookies", "history", "debugger", "management", "webRequestBlocking", "clipboardRead", "<all_urls>", "*://*/*", "https://*/*", "http://*/*", "tabs", "scripting":
				v.add("permission", rel, 0, p, "브라우저 권한이 확장 기능에 필요한지 확인하세요.")
			default:
				if strings.Contains(p, "://") {
					v.host(rel, 0, strings.Replace(p, "*://", "https://", 1))
				}
			}
		}
	case "plugin.json":
		var m struct {
			ID, Name, Type string
			Info           struct{ Version string }
			Backend        bool
		}
		if json.Unmarshal(data, &m) != nil || m.ID == "" {
			return
		}
		plugin("Grafana", m.ID, m.Info.Version)
		if m.Backend {
			v.add("permission", rel, 0, "서버 측 플러그인", "백엔드 실행 파일의 출처를 확인하세요.")
		}
	case "package.json", "composer.json":
		var m struct {
			Name, Version, Publisher string
			License                  json.RawMessage
			Engines                  struct{ VSCode string }
			ActivationEvents         []string
			Scripts                  map[string]json.RawMessage
		}
		if json.Unmarshal(data, &m) != nil {
			fail()
			return
		}
		var l string
		if json.Unmarshal(m.License, &l) == nil {
			v.license(rel, 0, l)
		}
		if m.Engines.VSCode != "" {
			plugin("VS Code", strings.TrimPrefix(m.Publisher+"."+m.Name, "."), m.Version)
			for _, a := range m.ActivationEvents {
				if a == "*" || a == "onStartupFinished" {
					v.add("permission", rel, 0, "자동 활성화", "편집기 시작 시 실행하는 코드를 확인하세요.")
					break
				}
			}
		}
		for _, hook := range []string{"preinstall", "install", "postinstall", "prepare", "post-install-cmd"} {
			if m.Scripts[hook] != nil {
				v.add("permission", rel, 0, hook, "패키지 설치 과정에서 실행할 스크립트를 확인하세요.")
			}
		}
	case "metadata", "pkg-info", "manifest.mf":
		if name == "metadata" && !strings.HasSuffix(strings.ToLower(path.Dir(rel)), ".dist-info") {
			return
		}
		header, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(data, '\n', '\n')))).ReadMIMEHeader()
		if err != nil {
			fail()
			return
		}
		if name == "manifest.mf" {
			if id := header.Get("Short-Name"); id != "" {
				plugin("Jenkins", id, header.Get("Plugin-Version"))
			}
			if id := header.Get("Implementation-Title"); id != "" {
				v.add("artifact", rel, 0, id, header.Get("Implementation-Version"))
			}
			return
		}
		if id := header.Get("Name"); id != "" {
			add("pypi", id, header.Get("Version"))
		}
		if id := header.Get("License-Expression"); id != "" {
			v.license(rel, 0, id)
		} else {
			v.license(rel, 0, header.Get("License"))
		}
	case "plugin.xml":
		var m struct {
			XMLName xml.Name `xml:"idea-plugin"`
			ID      string   `xml:"id"`
			Version string   `xml:"version"`
		}
		if xml.Unmarshal(data, &m) == nil {
			plugin("IntelliJ", m.ID, m.Version)
		}
	case "extension.vsixmanifest":
		var m struct {
			Identity struct {
				ID  string `xml:"Id,attr"`
				Ver string `xml:"Version,attr"`
			} `xml:"Metadata>Identity"`
		}
		if xml.Unmarshal(data, &m) != nil {
			fail()
			return
		}
		plugin("VSIX", m.Identity.ID, m.Identity.Ver)
	case "pom.xml":
		var m struct {
			Licenses []string `xml:"licenses>license>name"`
		}
		if xml.Unmarshal(data, &m) == nil {
			for _, l := range m.Licenses {
				v.license(rel, 0, l)
			}
		}
	case "pom.properties":
		if !inventory || !strings.Contains(strings.ToLower(rel), "meta-inf/maven/") {
			return
		}
		props := map[string]string{}
		for line := range bytes.Lines(data) {
			k, val, _ := strings.Cut(string(line), "=")
			props[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
		if metadataName.MatchString(props["groupId"]) && metadataName.MatchString(props["artifactId"]) && artifactVersion.MatchString(props["version"]) && len(props["version"]) <= 128 && len(c.packages) < maxExtraPackages {
			c.packages = append(c.packages, trivy.Package{Name: props["groupId"] + ":" + props["artifactId"], Version: props["version"], Ecosystem: "maven", Path: rel})
		} else {
			c.unresolved++
		}
	default:
		var m struct {
			ID      string `xml:"metadata>id"`
			Version string `xml:"metadata>version"`
			License string `xml:"metadata>license"`
		}
		if xml.Unmarshal(data, &m) != nil {
			fail()
			return
		}
		add("nuget", m.ID, m.Version)
		v.license(rel, 0, m.License)
	}
}
